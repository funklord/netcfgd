#!/bin/sh
# Acceptance test for the switch rig: configure it over SNMP the way a
# manager configures a real switch, with nothing but net-snmp's snmpget,
# snmpwalk and snmpset, and check both the SNMP view and what the kernel
# bridge actually holds.
#
# Runs under rig.sh, which provides the RIG_* environment and the namespace:
#
#	unshare -rn sh tests/switch/rig.sh -- sh tests/switch/check.sh
#
# Every client call is bounded (-t 3 -r 1: at most about 6 s each); the
# script runs a fixed list of steps and ends. Exit status is non-zero if any
# step failed.

set -u

: "${RIG_ADDRESS:?run me under tests/switch/rig.sh}"
PATH=/usr/sbin:/sbin:/usr/bin:/bin:$PATH

ok_count=0
fail_count=0

v2c="-v2c -c $RIG_COMMUNITY -t 3 -r 1 -On"
v3="-v3 -l authPriv -u $RIG_V3_USER -a SHA-256 -A $RIG_V3_AUTH -x AES -X $RIG_V3_PRIV -t 3 -r 1 -On"
v3_sha="-v3 -l authPriv -u $RIG_V3_SHA_USER -a SHA -A $RIG_V3_SHA_AUTH -x AES -X $RIG_V3_SHA_PRIV -t 3 -r 1 -On"

static=.1.3.6.1.2.1.17.7.1.4.3.1
current=.1.3.6.1.2.1.17.7.1.4.2.1
pvid=.1.3.6.1.2.1.17.7.1.4.5.1.1
base_port_ifindex=.1.3.6.1.2.1.17.1.4.1.2
poe_admin=.1.3.6.1.2.1.105.1.1.1.3.1
if_name=.1.3.6.1.2.1.31.1.1.1.1
if_alias=.1.3.6.1.2.1.31.1.1.1.18

ok() {
	ok_count=$((ok_count + 1))
	echo "ok    $1"
}

fail() {
	fail_count=$((fail_count + 1))
	echo "FAIL  $1"
	[ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/      /'
	return 0
}

# get_value OID [AUTH...]: the value alone, as snmpget prints it with -Oqv
get_value() {
	oid=$1
	shift
	# shellcheck disable=SC2086
	snmpget ${*:-$v2c} -Oqv "$RIG_ADDRESS" "$oid" 2>&1
}

# expect_value DESCRIPTION OID WANTED [AUTH]
expect_value() {
	got=$(get_value "$2" ${4:-})
	if [ "$got" = "$3" ]; then
		ok "$1"
	else
		fail "$1" "wanted '$3', got '$got'"
	fi
}

# expect_port_list DESCRIPTION OID WANTED: a PortList, always shown as hex
# (snmpget would print a list that happens to be printable, 0x20 for port 3,
# as text)
expect_port_list() {
	got=$(snmpget $v2c -Oqvx "$RIG_ADDRESS" "$2" 2>&1)
	got=$(printf '%s' "$got" | tr -d '"' | sed 's/ *$//')
	if [ "$got" = "$3" ]; then
		ok "$1"
	else
		fail "$1" "wanted '$3', got '$got'"
	fi
}

# set_ok DESCRIPTION OID TYPE VALUE [AUTH]
set_ok() {
	# shellcheck disable=SC2086
	if out=$(snmpset ${5:-$v2c} "$RIG_ADDRESS" "$2" "$3" "$4" 2>&1); then
		ok "$1"
	else
		fail "$1" "$out"
	fi
}

# set_refused DESCRIPTION REASON OID TYPE VALUE: the SET must fail with REASON
set_refused() {
	# shellcheck disable=SC2086
	if out=$(snmpset $v2c "$RIG_ADDRESS" "$3" "$4" "$5" 2>&1); then
		fail "$1" "accepted, wanted $2: $out"
	elif printf '%s\n' "$out" | grep -q "Reason: $2"; then
		ok "$1 ($2)"
	else
		fail "$1" "wanted $2, got: $out"
	fi
}

# kernel_flags PORT VID: the bridge's flags for VID on PORT, comma-separated,
# "member" when it is a member with no flags, "absent" when it is not one
kernel_flags() {
	bridge -j vlan show dev "$1" | python3 -I -c '
import json, sys
vid = int(sys.argv[1])
for entry in json.load(sys.stdin):
	for vlan in entry.get("vlans", []):
		if vlan["vlan"] <= vid <= vlan.get("vlanEnd", vlan["vlan"]):
			print(",".join(sorted(vlan.get("flags", []))) or "member")
			sys.exit(0)
print("absent")
' "$2"
}

# expect_kernel DESCRIPTION PORT VID WANTED
expect_kernel() {
	got=$(kernel_flags "$2" "$3")
	if [ "$got" = "$4" ]; then
		ok "$1"
	else
		fail "$1" "kernel has '$got' for VLAN $3 on $2, wanted '$4'"
	fi
}

echo "check: switch rig at $RIG_ADDRESS"

# -- what is there to begin with --------------------------------------------
walk=$(snmpwalk $v2c "$RIG_ADDRESS" .1.3.6.1.2.1.17 2>&1)
rows=$(printf '%s\n' "$walk" | grep -c "^$static\\.")
if [ "$rows" -ge 5 ]; then
	ok "walk of BRIDGE-MIB shows the static VLAN table ($rows objects)"
else
	fail "walk of BRIDGE-MIB shows the static VLAN table" "$walk"
fi
expect_value "VLAN 1 is named default" "$static.1.1" '"default"'
expect_port_list "VLAN 1 egress is all eight ports" "$static.2.1" FF
expect_value "dot1qMaxVlanId is 4094" .1.3.6.1.2.1.17.7.1.1.2.0 4094
expect_value "readable over v3 SHA-256/AES-128" .1.3.6.1.2.1.17.7.1.1.2.0 \
	4094 "$v3"
expect_value "readable over v3 SHA/AES-128" .1.3.6.1.2.1.17.7.1.1.2.0 \
	4094 "$v3_sha"

# -- VLAN 10 "staff": createAndWait, name, active ---------------------------
set_ok "createAndWait VLAN 10" "$static.5.10" i 5
expect_value "VLAN 10 row is notInService" "$static.5.10" 2
set_ok "name VLAN 10 staff" "$static.1.10" s staff
set_ok "activate VLAN 10" "$static.5.10" i 1
expect_value "VLAN 10 row is active" "$static.5.10" 1
expect_value "VLAN 10 is named staff" "$static.1.10" '"staff"'
set_refused "createAndGo of VLAN 10 again" inconsistentValue "$static.5.10" i 4
set_refused "createAndGo of VID 4095" noCreation "$static.5.4095" i 4

# -- p3 untagged in VLAN 10 with PVID 10, in the order a switch accepts -------
set_refused "PVID 10 on p3 before it is a member" inconsistentValue \
	"$pvid.3" u 10
set_ok "add p3 tagged to VLAN 10" "$static.2.10" x 20
set_ok "set p3 PVID 10" "$pvid.3" u 10
set_refused "p3 untagged in VLAN 10 while untagged in VLAN 1" \
	inconsistentValue "$static.4.10" x 20
set_ok "remove p3 from VLAN 1 untagged" "$static.4.1" x DF
set_ok "set p3 untagged in VLAN 10" "$static.4.10" x 20 "$v3"

expect_kernel "kernel: p3 is untagged PVID in VLAN 10" p3 10 \
	"Egress Untagged,PVID"
expect_kernel "kernel: p3 is tagged in VLAN 1" p3 1 member
expect_kernel "kernel: p2 is untouched in VLAN 1" p2 1 "Egress Untagged,PVID"
expect_kernel "kernel: p2 is not in VLAN 10" p2 10 absent
expect_value "SNMP: p3 PVID is 10" "$pvid.3" 10
expect_port_list "SNMP: VLAN 10 current untagged is p3" "$current.5.0.10" 20
expect_port_list "SNMP: VLAN 1 current untagged lacks p3" "$current.5.0.1" DF
expect_port_list "SNMP: VLAN 10 current egress is p3" "$current.4.0.10" 20

# -- refusals --------------------------------------------------------------
set_refused "p3 untagged in VLAN 1 as well as 10" inconsistentValue \
	"$static.4.1" x FF
expect_kernel "kernel: the refusal left p3 tagged in VLAN 1" p3 1 member
set_refused "p3 out of VLAN 10 while it is p3's PVID" inconsistentValue \
	"$static.2.10" x 00
set_refused "destroy VLAN 10 while it is p3's PVID" inconsistentValue \
	"$static.5.10" i 6
set_refused "forbid p3 in VLAN 10 while a member" inconsistentValue \
	"$static.3.10" x 20
set_refused "PVID 4095" wrongValue "$pvid.3" u 4095
set_refused "PVID as INTEGER rather than Unsigned32" wrongType "$pvid.3" i 1

# -- p3 back to VLAN 1, then VLAN 10 destroyed --------------------------------
set_ok "p3 tagged in VLAN 10" "$static.4.10" s ""
set_ok "p3 untagged in VLAN 1" "$static.4.1" x FF
set_ok "p3 PVID 1" "$pvid.3" u 1
set_ok "p3 out of VLAN 10" "$static.2.10" s ""
set_ok "destroy VLAN 10" "$static.5.10" i 6
expect_value "VLAN 10 row is gone" "$static.5.10" \
	"No Such Instance currently exists at this OID"
expect_kernel "kernel: VLAN 10 is gone from the bridge" br0 10 absent
expect_kernel "kernel: p3 is back untagged PVID in VLAN 1" p3 1 \
	"Egress Untagged,PVID"
set_refused "destroy VLAN 1" inconsistentValue "$static.5.1" i 6
expect_kernel "kernel: VLAN 1 is still there" br0 1 "Egress Untagged,PVID"

# -- IF-MIB, served by snmpd itself ----------------------------------------
p2_index=$(get_value "$base_port_ifindex.2")
expect_value "ifName of bridge port 2 is p2" "$if_name.$p2_index" '"p2"'
set_ok "ifAlias on p2" "$if_alias.$p2_index" s uplink-to-core "$v3_sha"
expect_value "ifAlias on p2 reads back" "$if_alias.$p2_index" \
	'"uplink-to-core"'

# -- PoE, kept in the state file -------------------------------------------
set_ok "PoE off on p4" "$poe_admin.4" i 2
expect_value "PoE on p4 reads off" "$poe_admin.4" 2
expect_value "PoE on p5 still on" "$poe_admin.5" 1
set_ok "PoE on on p4" "$poe_admin.4" i 1
expect_value "PoE on p4 reads on" "$poe_admin.4" 1
set_refused "PoE TruthValue 3" wrongValue "$poe_admin.4" i 3

echo "check: $ok_count ok, $fail_count FAIL"
[ "$fail_count" -eq 0 ]
