#!/bin/sh
# What a managed switch's ports hear over LLDP (project.md 10.1118), read by
# netcfgd from a real lldpd: the switch's lldpd is snmpd's AgentX subagent
# and hears a second lldpd across a veth, so the LLDP-MIB rows are an
# independent implementation's and not the rig's fixture.
#
#     unshare --map-users=auto --map-groups=auto --map-user=0 --map-group=0 -n \
#         env RIG_LLDPD=1 sh tests/switch/rig.sh -- sh tests/switch/lldpd_check.sh
#
# Run by `make switch-lldpd-check`. Needs the RIG_* variables rig.sh exports
# in its RIG_LLDPD mode, and c/ncfg built.
#
# HOW IT STOPS: a fixed list of steps; each `ncfg` call bounded by `timeout`,
# and each wait for lldpd a loop of at most 40 tries a second apart. rig.sh's
# trap stops snmpd, both lldpd and the peer namespace. The work directory is
# this script's and removed by its trap; a signal ends the run as well.
set -u
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
ncfg="$repo/c/ncfg"
ok=0
failed=0
pass() { ok=$((ok + 1)); echo "ok    $*"; }
miss() { failed=$((failed + 1)); echo "FAIL  $*"; }

[ -x "$ncfg" ] || { echo "lldpd_check: c/ncfg is not built (make -C c)"; exit 1; }
[ -n "${RIG_LLDPD_PEER_PID:-}" ] || { echo "lldpd_check: run under tests/switch/rig.sh with RIG_LLDPD=1"; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/lldp-check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 124' INT TERM
mkdir -p "$work/etc/secrets" "$work/run"
chmod 700 "$work/etc/secrets"
printf '%s' "$RIG_V3_AUTH" > "$work/etc/secrets/core-auth"
printf '%s' "$RIG_V3_PRIV" > "$work/etc/secrets/core-privacy"
chmod 600 "$work/etc/secrets/core-auth" "$work/etc/secrets/core-privacy"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
cat > "$work/etc/netcfgd.conf" <<CONF
managed_switch "core" {
	address = "127.0.0.1"
	snmp {
		port           = ${RIG_ADDRESS##*:}
		user           = "$RIG_V3_USER"
		auth_secret    = "@secret:core-auth"
		privacy_secret = "@secret:core-privacy"
	}
}
CONF

heard='hears "peer-host" on name eth0 ("uplink of peer"), chassis mac 02:00:5e:00:00:99'

# neighbours: `ncfg switch neighbours core` into $work/heard.
neighbours() {
	timeout 60 "$ncfg" switch neighbours core > "$work/heard" 2>&1
}

# until_heard PATTERN: ask again, a second apart, until the list matches;
# lldpd sends at once and every second, so 40 tries is ample at any load.
until_heard() {
	tries=0
	neighbours
	while ! grep -q -- "$1" "$work/heard" && [ "$tries" -lt 40 ]; do
		sleep 1
		tries=$((tries + 1))
		neighbours
	done
}

# lldpLocPortDesc of p3, ifIndex 16, as lldpd serves it.
local_description() {
	snmpget -v2c -c "$RIG_COMMUNITY" -t 2 -r 1 -On -Oqv "$RIG_ADDRESS" \
		.1.0.8802.1.1.2.1.3.7.1.4.16 2>/dev/null | tr -d '"'
}

# lldpLocPortIdSubtype of p3, ifIndex 16.
local_id_subtype() {
	snmpget -v2c -c "$RIG_COMMUNITY" -t 2 -r 1 -On -Oqv "$RIG_ADDRESS" \
		.1.0.8802.1.1.2.1.3.7.1.2.16 2>/dev/null
}

# 1. The peer's lldpd, heard by the switch's, read over LLDP-MIB. Its rows
# carry p3's ifIndex, 16, which as a bridge port is p16: only the switch's
# own local port row says it is p3.
until_heard 'hears'
if grep -q "^  port \"p3\" $heard\$" "$work/heard" && grep -q '1 LLDP neighbour$' "$work/heard"; then
	pass "lldpd's neighbour is on p3, by name, port and chassis, not on bridge port 16"
else
	miss "lldpd's neighbour: $(grep -e hears -e 'LLDP neighbour' "$work/heard" | tr '\n' ';')"
fi
timeout 60 "$ncfg" switch show core > "$work/show" 2>&1
if grep -q "^	# port \"p3\" $heard\$" "$work/show"; then
	pass "  and ncfg switch show lists it under the ports"
else
	miss "  switch show: $(grep -i 'hears\|LLDP' "$work/show" | head -2 | tr '\n' ';')"
fi
timeout 60 "$ncfg" status --json > "$work/status" 2> "$work/status.err"
if python3 -I - "$work/status" <<'PY'
import json, sys
switch = json.load(open(sys.argv[1]))["managed_switches"][0]
heard = switch.get("neighbours", [])
sys.exit(0 if len(heard) == 1 and heard[0]["port"] == "p3" and heard[0]["system_name"] == "peer-host"
         and heard[0]["port_id"] == "name eth0" and heard[0]["chassis"] == "mac 02:00:5e:00:00:99"
         else 1)
PY
then
	pass "  and ncfg status observes it"
else
	miss "  the observation: $(grep -o '"neighbours".\{0,200\}' "$work/status" | head -1)"
fi

# 2. An alias on the switch's p3: lldpd then describes the port by the alias
# and gives its name as the port ID, so the local row is matched by ID.
ip link set p3 alias desk
tries=0
while [ "$(local_description)" != "desk" ] && [ "$tries" -lt 40 ]; do
	sleep 1
	tries=$((tries + 1))
done
neighbours
if [ "$(local_description)" = "desk" ] && grep -q "^  port \"p3\" $heard\$" "$work/heard"; then
	pass "with p3 described as its alias, the neighbour is still on p3, by its port ID"
else
	miss "p3 aliased (lldpLocPortDesc '$(local_description)'): $(grep -e hears -e 'LLDP neighbour' "$work/heard" | tr '\n' ';')"
fi

# 3. The switch's lldpd told to send the MAC address as the port ID
# (`portidsubtype macaddress`), with p3 still aliased. lldpd 1.0.18 then
# serves the MAC as the local ID and the port's ifName as the description,
# not the alias, so the row still names p3 by its description; were it to
# name the port in neither, netcfgd would fall to the bridge port 16, p16.
# This stays as the guard for that.
LLDP_RIG_PORTID_TYPE=3 python3 -I "$repo/tests/switch/lldpd_resume.py" \
	-u "$RIG_DIR/lldpd-switch.socket" portidsubtype
tries=0
while [ "$(local_id_subtype)" != 3 ] && [ "$tries" -lt 40 ]; do
	sleep 1
	tries=$((tries + 1))
done
neighbours
if [ "$(local_id_subtype)" = 3 ] && ip -o link show p3 | grep -q ' alias desk' &&
   grep -q "^  port \"p3\" $heard\$" "$work/heard"; then
	pass "with the port ID the MAC and p3 aliased, the neighbour is on p3 and not on bridge port 16"
else
	miss "port ID subtype $(local_id_subtype), local description '$(local_description)': $(grep -e hears -e 'LLDP neighbour' "$work/heard" | tr '\n' ';')"
fi

# 4. The peer's lldpd stops: it sends a shutdown LLDPDU, and the switch's
# forgets the neighbour.
kill "$RIG_LLDPD_PEER_PID" 2>/dev/null || true
until_heard '0 LLDP neighbours'
if grep -q '0 LLDP neighbours; LLDP-MIB is served and no port has heard a neighbour' "$work/heard"; then
	pass "the peer stopped, no neighbour is listed, and LLDP-MIB is still served"
else
	miss "the peer stopped: $(grep -e hears -e 'LLDP neighbour' "$work/heard" | tr '\n' ';')"
fi

echo "lldpd_check: $ok ok, $failed FAIL"
[ "$failed" -eq 0 ]
