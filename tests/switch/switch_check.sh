#!/bin/sh
# netcfgd's own `managed_switch` against the simulated switch (project.md
# 10.1117): `ncfg plan` and `ncfg apply` set it over SNMP v3, the kernel's
# bridge behind the rig is read back, a second plan has nothing to do, a
# document with the old table puts it back, a change that would cut this
# host off the switch is refused, and what its ports hear over LLDP is listed
# (10.1118) and observed (10.1123).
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

# 5. What the switch hears over LLDP (10.1118), from the rig's LLDP-MIB or
# LLDP-V2-MIB rows (RIG_LLDP). The first two are the control: no LLDP agent,
# then one that has heard nothing, and no neighbour is listed in either.
document '"1: p1 p2 p3 p4 p5 p6 p7 p8"'
lldp() {
	printf '%s' "$1" > "$RIG_LLDP.part" && mv -f -- "$RIG_LLDP.part" "$RIG_LLDP"
}
peer='{"port": "PORT", "chassis_subtype": 4, "chassis": "02:00:5e:00:00:99", "port_subtype": 5,
	"port_id": "65:74:68:30", "port_description": "uplink of peer", "system_name": "peer-host"}'
heard='hears "peer-host" on name eth0 ("uplink of peer"), chassis mac 02:00:5e:00:00:99'
rm -f -- "$RIG_LLDP"
timeout 60 "$ncfg" switch neighbours core > "$work/heard" 2>&1
if grep -q '0 LLDP neighbours; the switch serves neither LLDP-MIB nor LLDP-V2-MIB' "$work/heard"; then
	pass "a switch with no LLDP agent has no neighbours, and says why"
else
	miss "no LLDP agent: $(head -2 "$work/heard")"
fi
lldp '{"version": 1, "neighbours": []}'
timeout 60 "$ncfg" switch neighbours core > "$work/heard" 2>&1
if grep -q '0 LLDP neighbours; LLDP-MIB is served and no port has heard a neighbour' "$work/heard" &&
    ! grep -q 'hears' "$work/heard"; then
	pass "  nor one whose LLDP-MIB has heard nothing"
else
	miss "  LLDP-MIB with no neighbour: $(head -2 "$work/heard")"
fi
lldp "{\"version\": 1, \"neighbours\": [$(echo "$peer" | sed 's/PORT/p3/')]}"
timeout 60 "$ncfg" switch neighbours core > "$work/heard" 2>&1
if grep -q "^  port \"p3\" $heard\$" "$work/heard" && grep -q '1 LLDP neighbour$' "$work/heard"; then
	pass "a neighbour LLDP-MIB numbers by bridge port is on p3, by name, port and chassis"
else
	miss "the LLDP-MIB neighbour: $(head -3 "$work/heard" | tr '\n' ';')"
fi
timeout 60 "$ncfg" switch show core > "$work/show" 2>&1
if grep -q "^	# port \"p3\" $heard\$" "$work/show"; then
	pass "  and ncfg switch show lists it under the ports"
else
	miss "  switch show: $(grep -i 'hears\|LLDP' "$work/show" | head -2 | tr '\n' ';')"
fi
# 6. The observation a window is shown (10.1123): each port's link from
# ifOperStatus, and the same neighbour, so a client need not read the switch.
timeout 60 "$ncfg" status --json > "$work/status" 2> "$work/status.err"
if python3 -I - "$work/status" <<'PY'
import json, sys
switch = json.load(open(sys.argv[1]))["managed_switches"][0]
ports = {port["name"]: port for port in switch["ports"]}
heard = switch.get("neighbours", [])
sys.exit(0 if ports["p3"]["link"] in (0, 1) and len(heard) == 1 and heard[0]["port"] == "p3"
         and heard[0]["system_name"] == "peer-host" and heard[0]["port_id"] == "name eth0"
         else 1)
PY
then
	pass "  and ncfg status observes it, with each port's link"
else
	miss "  the observation: $(grep -o '"neighbours".\{0,160\}' "$work/status" | head -1)"
fi
lldp "{\"version\": 2, \"neighbours\": [$(echo "$peer" | sed 's/PORT/p5/')]}"
timeout 60 "$ncfg" switch neighbours core > "$work/heard" 2>&1
if grep -q "^  port \"p5\" $heard\$" "$work/heard"; then
	pass "a switch with only LLDP-V2-MIB: its neighbour on p5, by ifIndex"
else
	miss "the LLDP-V2-MIB neighbour: $(head -3 "$work/heard" | tr '\n' ';')"
fi

echo "switch_check: $ok ok, $failed FAIL"
[ "$failed" -eq 0 ]
