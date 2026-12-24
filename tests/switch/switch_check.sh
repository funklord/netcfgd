#!/bin/sh
# netcfgd's own `managed_switch` against the simulated switch (project.md
# 10.1117): `ncfg plan` and `ncfg apply` set it over SNMP v3, the kernel's
# bridge behind the rig is read back, a second plan has nothing to do, a
# document with the old table puts it back, and a change that would cut this
# host off the switch is refused.
#
#     unshare -rn sh tests/switch/rig.sh -- sh tests/switch/switch_check.sh
#
# Run by `make switch-check`. Needs the RIG_* variables rig.sh exports, and
# c/ncfg built.
#
# HOW IT STOPS: a fixed list of steps, each `ncfg` call bounded by `timeout`;
# rig.sh's trap stops snmpd. The work directory is this script's and removed
# by its trap.
set -u
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
ncfg="$repo/c/ncfg"
ok=0
failed=0
pass() { ok=$((ok + 1)); echo "ok    $*"; }
miss() { failed=$((failed + 1)); echo "FAIL  $*"; }

[ -x "$ncfg" ] || { echo "switch_check: c/ncfg is not built (make -C c)"; exit 1; }
[ -n "${RIG_ADDRESS:-}" ] || { echo "switch_check: run under tests/switch/rig.sh"; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/switch-check.XXXXXX")
# A signal ends the run as well as cleaning up: `timeout` TERMs the whole
# group, and a trap that only removed the directory let the steps after it
# run on into a directory that was gone, failing with nothing to say why.
trap 'rm -rf -- "$work"' EXIT
trap 'exit 124' INT TERM
mkdir -p "$work/etc/secrets" "$work/run"
chmod 700 "$work/etc/secrets"
printf '%s' "$RIG_V3_AUTH" > "$work/etc/secrets/core-auth"
printf '%s' "$RIG_V3_PRIV" > "$work/etc/secrets/core-privacy"
chmod 600 "$work/etc/secrets/core-auth" "$work/etc/secrets/core-privacy"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"

# document VLANS [PORT_BLOCK]
document() {
	cat > "$work/etc/netcfgd.conf" <<CONF
managed_switch "core" {
	address = "127.0.0.1"
	snmp {
		port           = ${RIG_ADDRESS##*:}
		user           = "$RIG_V3_USER"
		auth_secret    = "@secret:core-auth"
		privacy_secret = "@secret:core-privacy"
	}
	uplinks = "p1"
	vlans   = [$1]
	${2:-}
}
CONF
}

# The kernel's bridge as "PORT VID FLAGS" lines.
bridge_table() {
	bridge -j vlan show | python3 -I -c '
import json, sys
for entry in json.load(sys.stdin):
	for vlan in entry["vlans"]:
		print(entry["ifname"], vlan["vlan"], ",".join(vlan.get("flags", [])))
'
}

# 1. What the switch holds, as a block writes it.
document '"1: p1 p2 p3 p4 p5 p6 p7 p8"'
timeout 60 "$ncfg" switch show core > "$work/show" 2>&1
if grep -q '"1: p1 p2 p3 p4 p5 p6 p7 p8"' "$work/show"; then
	pass "ncfg switch show prints the switch's VLAN 1 as a block writes it"
else
	miss "ncfg switch show: $(head -3 "$work/show")"
fi

# 2. The block: VLAN 10 named staff, p3 untagged in it, p8 tagged, p2's alias and PoE.
document '"1: p1 p2 p4 p5 p6 p7 p8", "10: p3 p8t"' \
    'vlan_names = ["10: staff"]
	port "p2" { alias = "desk"; poe = false }'
timeout 60 "$ncfg" plan > "$work/plan" 2>&1
if grep -q 'managed_switch.set' "$work/plan"; then
	pass "a plan has one managed_switch.set"
else
	miss "the plan has no managed_switch.set: $(head -3 "$work/plan")"
fi
if timeout 120 "$ncfg" apply > "$work/apply" 2>&1; then
	pass "ncfg apply sets the switch"
else
	miss "ncfg apply: $(tail -3 "$work/apply")"
fi
bridge_table > "$work/table"
if grep -q '^p3 10 PVID,Egress Untagged$' "$work/table" && ! grep -q '^p3 1 ' "$work/table"; then
	pass "  the kernel has p3 untagged in VLAN 10, its PVID, and out of VLAN 1"
else
	miss "  p3 in the kernel: $(grep '^p3 ' "$work/table" | tr '\n' ';')"
fi
if grep -q '^p8 10 $' "$work/table" && grep -q '^p8 1 PVID,Egress Untagged$' "$work/table"; then
	pass "  and p8 tagged in VLAN 10 beside its untagged VLAN 1"
else
	miss "  p8 in the kernel: $(grep '^p8 ' "$work/table" | tr '\n' ';')"
fi
timeout 60 "$ncfg" switch show core > "$work/show" 2>&1
if grep -q '"10: staff"' "$work/show" && grep -q 'port "p2": .*PoE off, alias desk' "$work/show"; then
	pass "  VLAN 10 named staff, and p2's PoE off and its alias desk"
else
	miss "  the switch reads: $(grep -E 'vlan_names|p2' "$work/show" | tr '\n' ';')"
fi
timeout 60 "$ncfg" plan > "$work/plan" 2>&1
if grep -q '^nothing to do' "$work/plan"; then
	pass "a second plan has nothing to do"
else
	miss "a second plan: $(head -3 "$work/plan")"
fi

# 3. The old table back: VLAN 10 must not exist, p2 as it was.
document '"1: p1 p2 p3 p4 p5 p6 p7 p8", "10:"' 'port "p2" { alias = ""; poe = true }'
if timeout 120 "$ncfg" apply > "$work/apply" 2>&1; then
	pass "a document with the old table applies"
else
	miss "the old table: $(tail -3 "$work/apply")"
fi
bridge_table > "$work/table"
if ! grep -q ' 10 ' "$work/table" && grep -q '^p3 1 PVID,Egress Untagged$' "$work/table"; then
	pass "  VLAN 10 is gone from the kernel and p3 is back in VLAN 1"
else
	miss "  the kernel holds: $(grep -E ' 10 |^p3 ' "$work/table" | tr '\n' ';')"
fi
timeout 60 "$ncfg" plan > "$work/plan" 2>&1
if grep -q '^nothing to do' "$work/plan"; then
	pass "  and the plan after it has nothing to do"
else
	miss "  the plan after it: $(head -3 "$work/plan")"
fi

# 4. Never locked out: the management VLAN off the uplink is refused.
document '"1: p2 p3 p4 p5 p6 p7 p8"'
timeout 60 "$ncfg" plan > "$work/plan" 2>&1
if grep -q 'would take the management VLAN 1 off uplink `p1`' "$work/plan" &&
    ! grep -q 'managed_switch.set' "$work/plan"; then
	pass "taking VLAN 1 off the uplink is refused, and nothing is planned"
else
	miss "the lockout: $(head -4 "$work/plan")"
fi

echo "switch_check: $ok ok, $failed FAIL"
[ "$failed" -eq 0 ]
