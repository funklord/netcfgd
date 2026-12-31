/*
 * action.c -- the four questions every op has to answer.
 *
 * Its name, whether it can cut somebody off, whether it is about the host
 * rather than an interface, and which interface it names. The Rust keeps them
 * as four `match`es over one enum and so does this, for the reason the frozen
 * witness exists: a fifth copy of the list is a fifth thing to disagree.
 *
 * **There is no `default:` arm in any of the four.** A wildcard is what let a
 * kind be added twice in this project without an answer, and `-Wswitch` is the
 * only thing here that can notice. Every switch lists every op.
 */
#include "ncfg/plan.h"
#include <string.h>

#include <stdio.h>
#include <stddef.h>

const char *ncfg_op_name(const ncfg_op_t *op)
{
	switch ((ncfg_op_kind_t)op->kind) {
	case NCFG_OP_LINK_CREATE:
		return "link.create";
	case NCFG_OP_LINK_DELETE:
		return "link.delete";
	case NCFG_OP_LINK_SET_MTU:
		return "link.set_mtu";
	case NCFG_OP_LINK_SET_MAC:
		return "link.set_mac";
	case NCFG_OP_LINK_SET_MASTER:
		return "link.set_master";
	case NCFG_OP_LINK_UNSET_MASTER:
		return "link.unset_master";
	case NCFG_OP_LINK_UP:
		return "link.up";
	case NCFG_OP_LINK_DOWN:
		return "link.down";
	case NCFG_OP_ADDR_ADD:
		return "addr.add";
	case NCFG_OP_ADDR_DEL:
		return "addr.del";
	case NCFG_OP_ROUTE_ADD:
		return "route.add";
	case NCFG_OP_ROUTE_DEL:
		return "route.del";
	case NCFG_OP_BACKEND_START:
		return "backend.start";
	case NCFG_OP_BACKEND_STOP:
		return "backend.stop";
	case NCFG_OP_BACKEND_RELOAD:
		return "backend.reload";
	case NCFG_OP_BRIDGE_VLAN_ADD:
		return "bridge.vlan.add";
	case NCFG_OP_BRIDGE_VLAN_DEL:
		return "bridge.vlan.del";
	case NCFG_OP_WIFI_SET_PROFILES:
		return "wifi.set_profiles";
	case NCFG_OP_WIFI_ASSOCIATE:
		return "wifi.associate";
	case NCFG_OP_WIFI_DISASSOCIATE:
		return "wifi.disassociate";
	case NCFG_OP_WIFI_SET_REGDOM:
		return "wifi.set_regdom";
	case NCFG_OP_ACCESS_CONTROL_ADD:
		return "access_control.add";
	case NCFG_OP_ACCESS_CONTROL_DEL:
		return "access_control.del";
	case NCFG_OP_NEIGHBOUR_ADD:
		return "neighbour.add";
	case NCFG_OP_NEIGHBOUR_DEL:
		return "neighbour.del";
	case NCFG_OP_STATION_STEER:
		return "station.steer";
	case NCFG_OP_LINK_SET_BOND:
		return "link.set_bond";
	case NCFG_OP_LINK_SET_BRIDGE:
		return "link.set_bridge";
	case NCFG_OP_LINK_SET_MACVLAN:
		return "link.set_macvlan";
	case NCFG_OP_LINK_SET_TUNNEL:
		return "link.set_tunnel";
	case NCFG_OP_LINK_SET_VXLAN:
		return "link.set_vxlan";
	case NCFG_OP_WG_SET_DEVICE:
		return "wg.set_device";
	case NCFG_OP_WG_SET_PEERS:
		return "wg.set_peers";
	case NCFG_OP_DNS_APPLY:
		return "dns.apply";
	case NCFG_OP_LINK_SET_OFFLOADS:
		return "link.set_offloads";
	case NCFG_OP_LINK_SET_LINK_MODES:
		return "link.set_link_modes";
	case NCFG_OP_LINK_SET_RINGS:
		return "link.set_rings";
	case NCFG_OP_LINK_SET_WDS:
		return "link.set_wds";
	case NCFG_OP_WIFI_SET_POWER_SAVE:
		return "wifi.set_power_save";
	case NCFG_OP_WIFI_JOIN:
		return "wifi.join";
	case NCFG_OP_WIFI_SCAN:
		return "wifi.scan";
	case NCFG_OP_LINK_SET_ISOLATED:
		return "link.set_isolated";
	case NCFG_OP_LINK_SET_WOL:
		return "link.set_wol";
	case NCFG_OP_LINK_SET_IPV6_TOKEN:
		return "link.set_ipv6_token";
	case NCFG_OP_RULE_ADD:
		return "rule.add";
	case NCFG_OP_RULE_DEL:
		return "rule.del";
	case NCFG_OP_QDISC_SET:
		return "qdisc.set";
	case NCFG_OP_QDISC_RESET:
		return "qdisc.reset";
	case NCFG_OP_INGRESS_REDIRECT:
		return "ingress.redirect";
	case NCFG_OP_INGRESS_REDIRECT_CLEAR:
		return "ingress.redirect.clear";
	case NCFG_OP_SYSCTL_SET_FORWARDING:
		return "sysctl.set_forwarding";
	case NCFG_OP_SYSCTL_SET_PRIVACY:
		return "sysctl.set_privacy";
	case NCFG_OP_SYSCTL_SET_ACCEPT_RA:
		return "sysctl.set_accept_ra";
	case NCFG_OP_HOSTNAME_SET:
		return "hostname.set";
	case NCFG_OP_NFTABLES_REPLACE:
		return "nftables.replace";
	case NCFG_OP_FIREWALL_REPLACES:
		return "firewall.replaces";
	case NCFG_OP_HOOK_RUN:
		return "hook.run";
	case NCFG_OP_COMMIT_ARM:
		return "commit.arm";
	case NCFG_OP_COMMIT_CONFIRM:
		return "commit.confirm";
	case NCFG_OP_COMMIT_REVERT:
		return "commit.revert";
	case NCFG_OP_SWCONFIG_SET:
		return "swconfig.set";
	case NCFG_OP_MANAGED_SWITCH_SET:
		return "managed_switch.set";
	case NCFG_OP_UNIFI_SET:
		return "unifi.set";
	case NCFG_OP_UNIFI_DELETE:
		return "unifi.delete";
	}
	return "";
}

/*
 * Whether this action can interrupt traffic on the interface it touches.
 *
 * `link.set_mtu` counts as disruptive deliberately. Lowering an MTU interrupts
 * traffic in flight and raising it can black-hole a path until PMTU discovery
 * catches up; a guard that allowed it for convenience would be a guard nobody
 * could rely on.
 */
int ncfg_op_is_disruptive(const ncfg_op_t *op)
{
	switch ((ncfg_op_kind_t)op->kind) {
	case NCFG_OP_LINK_DELETE:
	case NCFG_OP_LINK_DOWN:
	case NCFG_OP_LINK_SET_MASTER:
	case NCFG_OP_LINK_UNSET_MASTER:
	case NCFG_OP_LINK_SET_MAC:
	case NCFG_OP_LINK_SET_MTU:
	case NCFG_OP_ADDR_DEL:
	case NCFG_OP_ROUTE_DEL:
	case NCFG_OP_BACKEND_STOP:
	case NCFG_OP_BACKEND_RELOAD:
	case NCFG_OP_WIFI_DISASSOCIATE:
	case NCFG_OP_WIFI_ASSOCIATE:
	/* A radio joined somewhere else carries nothing of what it carried. */
	case NCFG_OP_WIFI_JOIN:
	case NCFG_OP_WG_SET_DEVICE:
	case NCFG_OP_WG_SET_PEERS:
	/* Spanning tree converging is a bridge not forwarding for as long as the
	 * forward delay says, which on a live bridge is traffic stopping. */
	case NCFG_OP_LINK_SET_BRIDGE:
	/* Changing a bond's mode restarts how traffic is distributed across its
	 * members, which on a live bond is a pause. */
	case NCFG_OP_LINK_SET_BOND:
	/* A macvlan's mode is how it sees the other macvlans on the same NIC, so
	 * changing it moves what can reach what -- and the kernel takes it on a
	 * live device, which is exactly when that matters. */
	case NCFG_OP_LINK_SET_MACVLAN:
	/* Moving a tunnel's endpoint moves the far end: everything inside the
	 * tunnel stops until the other side agrees. The same for a VXLAN, whose
	 * remote is where the encapsulated frames go. */
	case NCFG_OP_LINK_SET_TUNNEL:
	case NCFG_OP_LINK_SET_VXLAN:
	/* Removing a VLAN from a port stops traffic in it reaching that port,
	 * which is the same kind of interruption as taking an address away. */
	case NCFG_OP_BRIDGE_VLAN_DEL:
	/* Withdrawing a rule sends traffic back to the main table, which on a
	 * policy-routed host is the difference between reaching a network and
	 * not. Clearing a redirect stops everything arriving on the interface
	 * being shaped, which on a saturated line is the same kind of loss. */
	case NCFG_OP_RULE_DEL:
	case NCFG_OP_INGRESS_REDIRECT_CLEAR:
	/* A change of speed, duplex or autonegotiation retrains the PHY: the
	 * carrier drops for a second or more, and a forced mode the far end does
	 * not match is a link that stays down. */
	case NCFG_OP_LINK_SET_LINK_MODES:
	/* Resizing a ring resets the queue it belongs to, and on most physical
	 * drivers -- e1000e, igb, ixgbe -- the whole NIC: the carrier drops. */
	case NCFG_OP_LINK_SET_RINGS:
		return 1;
	/*
	 * Turning forwarding off cuts every host behind this interface off from
	 * everything in front of it, which is a worse interruption than taking one
	 * address away. Turning it on interrupts nothing, so a guard has no reason
	 * to block it and blocking it would leave a router that cannot route.
	 */
	case NCFG_OP_SYSCTL_SET_FORWARDING:
		return !op->u.forwarding.enabled;
	/*
	 * Directional, and it is hostapd that makes it so rather than a judgement
	 * here: `DENY_ACL ADD_MAC` calls `hostapd_disassoc_deny_mac` and
	 * `ACCEPT_ACL DEL_MAC` calls `hostapd_disassoc_accept_mac`, so those two
	 * take a device off the network as part of doing what they were asked. The
	 * other two directions grant access and interrupt nobody.
	 *
	 * A guard on the radio therefore blocks exactly the edit that disconnects
	 * somebody, which is what an operator adding a station to a deny list is
	 * doing on purpose -- and what an operator deleting the wrong line from an
	 * allow list is doing by accident.
	 */
	case NCFG_OP_ACCESS_CONTROL_ADD:
		return op->u.access_control.list == NCFG_ACL_POLICY_DENY;
	case NCFG_OP_ACCESS_CONTROL_DEL:
		return op->u.access_control.list == NCFG_ACL_POLICY_ALLOW;
	/* An advisory request leaves the station where it is unless it chooses
	 * to go; disassociation imminent takes it off whether it goes or not. */
	case NCFG_OP_STATION_STEER:
		return op->u.steer.imminent;
	/*
	 * A hook is arbitrary shell and netcfgd cannot know what it does. What it
	 * does know is which transition the hook belongs to, and the down phases
	 * belong to one that takes the interface away -- so a guard has to refuse
	 * them with the `link.down` they bracket. Getting this wrong is worse than
	 * an unguarded interface: the script that unmounts the share runs, the
	 * guard keeps the interface up, and the operator is left with a working
	 * link and no mount. Found by a fixture asserting the pair, decision 0063.
	 *
	 * The up phases are not disruptive: they belong to bringing an interface
	 * *into* service, which a guard exists to protect rather than to prevent.
	 */
	case NCFG_OP_HOOK_RUN:
		return op->u.hook.phase == NCFG_HOOK_PHASE_PRE_DOWN ||
		    op->u.hook.phase == NCFG_HOOK_PHASE_DOWN ||
		    op->u.hook.phase == NCFG_HOOK_PHASE_POST_DOWN;
	case NCFG_OP_LINK_CREATE:
	case NCFG_OP_LINK_UP:
	case NCFG_OP_ADDR_ADD:
	case NCFG_OP_ROUTE_ADD:
	case NCFG_OP_BACKEND_START:
	case NCFG_OP_WIFI_SET_PROFILES:
	case NCFG_OP_WIFI_SET_REGDOM:
	case NCFG_OP_DNS_APPLY:
	case NCFG_OP_COMMIT_ARM:
	case NCFG_OP_COMMIT_CONFIRM:
	case NCFG_OP_BRIDGE_VLAN_ADD:
	/* Replacing a qdisc discards whatever is queued on the interface, which is
	 * a few milliseconds of loss that TCP absorbs -- not the kind of
	 * interruption a guard exists to prevent. Calling it disruptive would
	 * block the one change that fixes a link already dropping packets from
	 * bufferbloat. */
	case NCFG_OP_QDISC_SET:
	case NCFG_OP_QDISC_RESET:
	case NCFG_OP_INGRESS_REDIRECT:
	/* Not because replacing the table is harmless -- withdrawing NAT cuts off
	 * a whole LAN. It is because this op names no interface, so no guard can
	 * match it anyway, and claiming otherwise would suggest a protection that
	 * does not exist. The commit-confirm inverse is what covers this one. */
	case NCFG_OP_NFTABLES_REPLACE:
	case NCFG_OP_FIREWALL_REPLACES:
	/* Adding a rule changes which table a packet consults, which can move
	 * traffic -- but a guard protects an interface, and a rule names at most
	 * one incidentally. Removing one is the disruptive direction, above. */
	case NCFG_OP_RULE_ADD:
	/* Changing the host half of an address the router supplies does change an
	 * address -- but SLAAC addresses are not netcfgd's and the old one lingers
	 * until it expires, so nothing is cut off at the moment of the change. */
	case NCFG_OP_LINK_SET_IPV6_TOKEN:
	/* The hostname is not traffic. Changing it can confuse something that
	 * cached it -- a Kerberos ticket, a shell prompt -- but nothing in flight
	 * is cut, and a guard exists to protect a connection. */
	case NCFG_OP_HOSTNAME_SET:
	/* Turning temporary addresses on adds an address and prefers it for new
	 * connections; turning them off stops new ones being made. The stable
	 * address is there throughout, unlike `addr.del`. */
	case NCFG_OP_SYSCTL_SET_PRIVACY:
	/* Making the kernel listen to advertisements adds an address; giving the
	 * interface back stops new ones arriving and takes nothing away that is
	 * already there. Neither cuts a connection. */
	case NCFG_OP_SYSCTL_SET_ACCEPT_RA:
	/* Toggling an offload re-initialises the driver's transmit path on some
	 * hardware, which drops what is queued. That is a packet or two, not a
	 * lost session -- and a guard that blocked it would block the change most
	 * often made to fix a NIC that is already corrupting traffic. */
	case NCFG_OP_LINK_SET_OFFLOADS:
	/* Measured: a station stays associated while its four-address mode is
	 * changed (10.587), so nothing in flight is cut by it. Nor by its power saving. */
	case NCFG_OP_LINK_SET_WDS:
	case NCFG_OP_WIFI_SET_POWER_SAVE:
	/* A scan is heard on the channels a radio not yet joined goes through. */
	case NCFG_OP_WIFI_SCAN:
	/* Isolating a port changes which of the bridge's ports reach each other,
	 * not whether this machine keeps its own connection (10.912). */
	case NCFG_OP_LINK_SET_ISOLATED:
	/* Wake-on-LAN says what wakes a sleeping machine; the awake one's link
	 * is not touched by it (10.917). */
	case NCFG_OP_LINK_SET_WOL:
	/* A neighbour list only changes what a station is told about where it
	 * may go; nothing associated is moved by it (10.595). */
	case NCFG_OP_NEIGHBOUR_ADD:
	case NCFG_OP_NEIGHBOUR_DEL:
	case NCFG_OP_COMMIT_REVERT:
		return 0;
	/* A switch's VLANs moved is a port's traffic in another segment, or in
	 * none, from the moment it is applied. */
	case NCFG_OP_SWCONFIG_SET:
	/* A managed switch's ports moved are the same, a network away. */
	case NCFG_OP_MANAGED_SWITCH_SET:
		return 1;
	/* A VLAN or a WiFi network changed on a controller is every access
	 * point and switch port it manages, from the moment it provisions. */
	case NCFG_OP_UNIFI_SET:
	case NCFG_OP_UNIFI_DELETE:
		return 1;
	}
	return 0;
}

int ncfg_op_is_host_wide_config(const ncfg_op_t *op)
{
	/* The DNS delivery and the hostname (0165), and netcfgd's nftables table
	 * and its policy rules (0318): the objects that are the host's rather
	 * than an interface's. Not the commit ops, which name no interface either
	 * and must never be swept into a drift pass. */
	return op->kind == NCFG_OP_DNS_APPLY || op->kind == NCFG_OP_HOSTNAME_SET ||
	    op->kind == NCFG_OP_SWCONFIG_SET || op->kind == NCFG_OP_MANAGED_SWITCH_SET ||
	    op->kind == NCFG_OP_UNIFI_SET || op->kind == NCFG_OP_UNIFI_DELETE ||
	    op->kind == NCFG_OP_NFTABLES_REPLACE || op->kind == NCFG_OP_FIREWALL_REPLACES ||
	    op->kind == NCFG_OP_RULE_ADD ||
	    op->kind == NCFG_OP_RULE_DEL;
}

/*
 * The class of object an op acts on, which is deliberately not the op's name.
 *
 * `plan.h` has the argument: two actions against one object share a subject,
 * and a value somebody may own separately from its link gets a class of its
 * own. A kind missing from here has no subject and `ncfg_op_subject` says so,
 * which is how a new op kind announces that nothing can lock or guard it yet.
 */
static const char *subject_class(int kind)
{
	switch ((ncfg_op_kind_t)kind) {
	case NCFG_OP_LINK_CREATE:
	case NCFG_OP_LINK_DELETE:
	case NCFG_OP_LINK_UP:
	case NCFG_OP_LINK_DOWN:
		return "link";
	case NCFG_OP_LINK_SET_MTU:
		return "mtu";
	case NCFG_OP_LINK_SET_MAC:
		return "mac";
	case NCFG_OP_LINK_SET_MASTER:
	case NCFG_OP_LINK_UNSET_MASTER:
		return "master";
	case NCFG_OP_LINK_SET_BOND:
		return "bond";
	case NCFG_OP_LINK_SET_BRIDGE:
		return "bridge";
	case NCFG_OP_LINK_SET_MACVLAN:
		return "macvlan";
	case NCFG_OP_LINK_SET_TUNNEL:
		return "tunnel";
	case NCFG_OP_LINK_SET_VXLAN:
		return "vxlan";
	case NCFG_OP_LINK_SET_OFFLOADS:
		return "offloads";
	case NCFG_OP_LINK_SET_LINK_MODES:
		return "link_modes";
	case NCFG_OP_LINK_SET_RINGS:
		return "rings";
	case NCFG_OP_LINK_SET_WDS:
		return "wds";
	case NCFG_OP_WIFI_SET_POWER_SAVE:
		return "power_save";
	case NCFG_OP_LINK_SET_ISOLATED:
		return "isolated";
	case NCFG_OP_LINK_SET_WOL:
		return "wol";
	case NCFG_OP_LINK_SET_IPV6_TOKEN:
		return "token";
	case NCFG_OP_ADDR_ADD:
	case NCFG_OP_ADDR_DEL:
		return "addr";
	case NCFG_OP_ROUTE_ADD:
	case NCFG_OP_ROUTE_DEL:
		return "route";
	case NCFG_OP_RULE_ADD:
	case NCFG_OP_RULE_DEL:
		return "iprule";
	case NCFG_OP_BACKEND_START:
	case NCFG_OP_BACKEND_STOP:
	case NCFG_OP_BACKEND_RELOAD:
		return "backend";
	case NCFG_OP_BRIDGE_VLAN_ADD:
	case NCFG_OP_BRIDGE_VLAN_DEL:
		return "vlan";
	case NCFG_OP_WIFI_SET_PROFILES:
	case NCFG_OP_WIFI_ASSOCIATE:
	case NCFG_OP_WIFI_DISASSOCIATE:
	case NCFG_OP_WIFI_JOIN:
	case NCFG_OP_WIFI_SCAN:
		return "wifi";
	case NCFG_OP_WIFI_SET_REGDOM:
		return "regdom";
	case NCFG_OP_ACCESS_CONTROL_ADD:
	case NCFG_OP_ACCESS_CONTROL_DEL:
		return "acl";
	case NCFG_OP_NEIGHBOUR_ADD:
	case NCFG_OP_NEIGHBOUR_DEL:
		return "neighbour";
	case NCFG_OP_STATION_STEER:
		return "station";
	case NCFG_OP_WG_SET_DEVICE:
	case NCFG_OP_WG_SET_PEERS:
		return "wireguard";
	case NCFG_OP_QDISC_SET:
	case NCFG_OP_QDISC_RESET:
		return "qdisc";
	case NCFG_OP_INGRESS_REDIRECT:
	case NCFG_OP_INGRESS_REDIRECT_CLEAR:
		return "ingress";
	case NCFG_OP_SYSCTL_SET_FORWARDING:
		return "forwarding";
	case NCFG_OP_SYSCTL_SET_PRIVACY:
		return "privacy";
	case NCFG_OP_SYSCTL_SET_ACCEPT_RA:
		return "accept_ra";
	case NCFG_OP_DNS_APPLY:
		return "dns";
	/* The whole table, NAT and the firewall together, since 10.592: a lock
	 * on `nat` would otherwise freeze a firewall it does not name. */
	case NCFG_OP_NFTABLES_REPLACE:
		return "nftables";
	case NCFG_OP_FIREWALL_REPLACES:
		return "other_firewalls";
	case NCFG_OP_HOSTNAME_SET:
		return "hostname";
	case NCFG_OP_HOOK_RUN:
		return "hook";
	/*
	 * **The commit family has no subject, deliberately.** Arming and
	 * confirming a window are not configuration -- they are how a change is
	 * made safely -- and a lock over them would be a lock over the mechanism
	 * that rescues a locked-out machine. 0290's refusal path uses them.
	 */
	case NCFG_OP_COMMIT_ARM:
	case NCFG_OP_COMMIT_CONFIRM:
	case NCFG_OP_COMMIT_REVERT:
		return NULL;
	case NCFG_OP_SWCONFIG_SET:
		return "swconfig";
	case NCFG_OP_MANAGED_SWITCH_SET:
		return "managed_switch";
	case NCFG_OP_UNIFI_SET:
	case NCFG_OP_UNIFI_DELETE:
		return "unifi";
	}
	return NULL;
}

int ncfg_op_subject_class_known(const char *name, size_t length)
{
	int kind;

	if (!name || length == 0u) {
		return 0;
	}
	for (kind = 0; kind <= NCFG_OP_UNIFI_DELETE; kind++) {
		const char *class_name = subject_class(kind);

		if (!class_name) {
			continue;
		}
		if (strlen(class_name) == length && memcmp(class_name, name, length) == 0) {
			return 1;
		}
	}
	return 0;
}

int ncfg_op_subject(const ncfg_op_t *op, char *out, size_t out_size)
{
	const char *class_name;
	const char *scope;
	char        detail[96];
	int         written;

	if (!op || !out || out_size == 0u) {
		return 0;
	}
	out[0] = '\0';
	class_name = subject_class(op->kind);
	if (!class_name) {
		return 0;
	}
	scope = ncfg_op_interface(op);
	detail[0] = '\0';
	switch ((ncfg_op_kind_t)op->kind) {
	case NCFG_OP_ADDR_ADD:
		(void)snprintf(detail, sizeof(detail), "%s", op->u.addr_add.addr ?
		    op->u.addr_add.addr : "");
		break;
	case NCFG_OP_ADDR_DEL:
		(void)snprintf(detail, sizeof(detail), "%s", op->u.addr_del.addr ?
		    op->u.addr_del.addr : "");
		break;
	case NCFG_OP_ROUTE_ADD:
	case NCFG_OP_ROUTE_DEL:
		if (op->u.route.route && op->u.route.route->destination) {
			(void)snprintf(detail, sizeof(detail), "%s", op->u.route.route->destination);
		}
		break;
	case NCFG_OP_RULE_ADD:
	case NCFG_OP_RULE_DEL:
		if (op->u.rule.rule) {
			(void)snprintf(detail, sizeof(detail), "%lld",
			    (long long)op->u.rule.rule->priority);
		}
		break;
	case NCFG_OP_BACKEND_START:
	case NCFG_OP_BACKEND_STOP:
	case NCFG_OP_BACKEND_RELOAD:
		(void)snprintf(detail, sizeof(detail), "%s",
		    ncfg_backend_kind_name(op->u.backend.kind));
		break;
	case NCFG_OP_BRIDGE_VLAN_ADD:
	case NCFG_OP_BRIDGE_VLAN_DEL:
		(void)snprintf(detail, sizeof(detail), "%lld", (long long)op->u.bridge_vlan.vid);
		break;
	case NCFG_OP_ACCESS_CONTROL_ADD:
	case NCFG_OP_ACCESS_CONTROL_DEL:
		(void)snprintf(detail, sizeof(detail), "%s", op->u.access_control.station ?
		    op->u.access_control.station : "");
		break;
	case NCFG_OP_STATION_STEER:
		(void)snprintf(detail, sizeof(detail), "%s", op->u.steer.station ?
		    op->u.steer.station : "");
		break;
	case NCFG_OP_NEIGHBOUR_ADD:
	case NCFG_OP_NEIGHBOUR_DEL:
		(void)snprintf(detail, sizeof(detail), "%s", op->u.neighbour.bssid ?
		    op->u.neighbour.bssid : "");
		break;
	case NCFG_OP_HOOK_RUN:
		(void)snprintf(detail, sizeof(detail), "%s",
		    ncfg_hook_phase_name(op->u.hook.phase));
		break;
	/* One subject a switch, as two switches are two things (10.1117). */
	case NCFG_OP_MANAGED_SWITCH_SET:
		(void)snprintf(detail, sizeof(detail), "%s", op->u.managed_switch.name ?
		    op->u.managed_switch.name : "");
		break;
	default:
		break;
	}
	/* **`host` rather than an empty scope**, so that every subject has two
	 * parts and a reader never has to know which classes are host-wide to
	 * parse one. */
	written = snprintf(out, out_size, "%s:%s%s%s", class_name, scope ? scope : "host",
	    detail[0] ? "/" : "", detail);
	if (written < 0 || (size_t)written >= out_size) {
		/* Refused rather than truncated: a key cut short can collide with
		 * another, and a subject that silently names the wrong object is
		 * worse than one that could not be built. */
		out[0] = '\0';
		return 0;
	}
	return 1;
}

const char *ncfg_op_interface(const ncfg_op_t *op)
{
	switch ((ncfg_op_kind_t)op->kind) {
	case NCFG_OP_LINK_CREATE:
		return op->u.link_create.name;
	case NCFG_OP_LINK_SET_MTU:
		return op->u.set_mtu.name;
	case NCFG_OP_LINK_SET_MAC:
		return op->u.set_mac.name;
	case NCFG_OP_LINK_SET_MASTER:
		return op->u.set_master.name;
	case NCFG_OP_LINK_SET_BOND:
		return op->u.set_bond.name;
	case NCFG_OP_LINK_SET_IPV6_TOKEN:
		return op->u.set_ipv6_token.name;
	case NCFG_OP_LINK_SET_OFFLOADS:
		return op->u.set_offloads.name;
	case NCFG_OP_LINK_SET_LINK_MODES:
		return op->u.set_link_modes.name;
	case NCFG_OP_LINK_SET_RINGS:
		return op->u.set_rings.name;
	case NCFG_OP_LINK_SET_WDS:
	case NCFG_OP_WIFI_SET_POWER_SAVE:
		return op->u.set_wds.name;
	case NCFG_OP_WIFI_JOIN:
	case NCFG_OP_WIFI_SCAN:
		return op->u.wifi_join.name;
	case NCFG_OP_LINK_SET_ISOLATED:
		return op->u.set_isolated.name;
	case NCFG_OP_LINK_SET_WOL:
		return op->u.set_wol.name;
	case NCFG_OP_LINK_DELETE:
	case NCFG_OP_LINK_UNSET_MASTER:
	case NCFG_OP_LINK_UP:
	case NCFG_OP_LINK_DOWN:
	case NCFG_OP_LINK_SET_BRIDGE:
	case NCFG_OP_LINK_SET_MACVLAN:
	case NCFG_OP_LINK_SET_TUNNEL:
	case NCFG_OP_LINK_SET_VXLAN:
		return op->u.named.name;
	case NCFG_OP_ADDR_ADD:
		return op->u.addr_add.iface;
	case NCFG_OP_ADDR_DEL:
		return op->u.addr_del.iface;
	case NCFG_OP_ROUTE_ADD:
	case NCFG_OP_ROUTE_DEL:
		return op->u.route.iface;
	case NCFG_OP_BACKEND_START:
	case NCFG_OP_BACKEND_STOP:
	case NCFG_OP_BACKEND_RELOAD:
		return op->u.backend.iface;
	case NCFG_OP_BRIDGE_VLAN_ADD:
	case NCFG_OP_BRIDGE_VLAN_DEL:
		return op->u.bridge_vlan.iface;
	case NCFG_OP_WIFI_SET_PROFILES:
		return op->u.set_profiles.device;
	case NCFG_OP_WIFI_ASSOCIATE:
		return op->u.associate.device;
	case NCFG_OP_WIFI_DISASSOCIATE:
		return op->u.device.device;
	case NCFG_OP_WIFI_SET_REGDOM:
		return op->u.regdom.device;
	case NCFG_OP_ACCESS_CONTROL_ADD:
	case NCFG_OP_ACCESS_CONTROL_DEL:
		return op->u.access_control.iface;
	case NCFG_OP_NEIGHBOUR_ADD:
	case NCFG_OP_NEIGHBOUR_DEL:
		return op->u.neighbour.iface;
	case NCFG_OP_STATION_STEER:
		return op->u.steer.iface;
	case NCFG_OP_WG_SET_DEVICE:
		return op->u.wg_device.iface;
	case NCFG_OP_WG_SET_PEERS:
		return op->u.wg_peers.iface;
	case NCFG_OP_QDISC_SET:
		return op->u.qdisc.iface;
	case NCFG_OP_QDISC_RESET:
	case NCFG_OP_INGRESS_REDIRECT_CLEAR:
		return op->u.iface.iface;
	case NCFG_OP_INGRESS_REDIRECT:
		return op->u.redirect.iface;
	case NCFG_OP_SYSCTL_SET_FORWARDING:
		return op->u.forwarding.iface;
	case NCFG_OP_SYSCTL_SET_PRIVACY:
		return op->u.privacy.iface;
	case NCFG_OP_SYSCTL_SET_ACCEPT_RA:
		return op->u.accept_ra.iface;
	case NCFG_OP_HOOK_RUN:
		return op->u.hook.iface;
	/*
	 * Deliberately not attributed to an interface even though several name
	 * one. The nftables table is one object and replacing it is one change to
	 * the host, so a guard on any single uplink has no standing to refuse it.
	 * A rule is host-wide: `iif`/`oif` are selectors, not ownership. The
	 * hostname belongs to the machine, not to the device whose lease suggested
	 * it. And a DNS scope is delivered by a backend that serves the host.
	 */
	case NCFG_OP_RULE_ADD:
	case NCFG_OP_RULE_DEL:
	case NCFG_OP_NFTABLES_REPLACE:
	case NCFG_OP_FIREWALL_REPLACES:
	case NCFG_OP_HOSTNAME_SET:
	case NCFG_OP_DNS_APPLY:
	case NCFG_OP_COMMIT_ARM:
	case NCFG_OP_COMMIT_CONFIRM:
	case NCFG_OP_COMMIT_REVERT:
	/* A switch is no interface: its name is swconfig's, not the kernel's. */
	case NCFG_OP_SWCONFIG_SET:
	/* Nor is a switch a network away. */
	case NCFG_OP_MANAGED_SWITCH_SET:
	/* Nor is a controller's object anything of this machine's. */
	case NCFG_OP_UNIFI_SET:
	case NCFG_OP_UNIFI_DELETE:
		return NULL;
	}
	return NULL;
}

/*
 * One line saying what an action does and why.
 *
 * `plan.h` says why this is here rather than in the one caller that had it.
 *
 * `<absent>` on either side is the planner's word, not this one's: a field
 * that is not there is a value, and rendering it as an empty string would make
 * "the document says nothing" and "the document says the empty string" the
 * same line.
 */
const char *ncfg_action_describe(const char *op, const ncfg_reason_t *reason, char *out,
    size_t out_size)
{
	char where[80];

	where[0] = '\0';
	if (reason->interface) {
		(void)snprintf(where, sizeof(where), " %s", reason->interface);
	}
	(void)snprintf(out, out_size, "%s%s  %s: %s (was %s)", op ? op : "?", where,
	    reason->field ? reason->field : "", reason->desired ? reason->desired : "",
	    reason->observed ? reason->observed : "");
	return out;
}
