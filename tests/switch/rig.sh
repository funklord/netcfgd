#!/bin/sh
# A simulated managed switch: a VLAN-filtering Linux bridge with eight ports,
# managed over SNMP by net-snmp's snmpd with qbridge_agent.py behind it.
#
# Run it inside a network namespace of its own, never in the host's:
#
#	unshare -rn sh tests/switch/rig.sh                  # waits
#	unshare -rn sh tests/switch/rig.sh -- sh tests/switch/check.sh
#
# (`-r` is `--map-root-user`: root in a new user namespace, which is what
# gives CAP_NET_ADMIN over the new network namespace `-n` makes, and nothing
# outside it.) With a command after `--` it runs that command with the rig
# up, tears the rig down and exits with the command's status; without one it
# waits.
#
# What makes it stop:
#	- the command after `--` exiting;
#	- without a command, RIG_LIFETIME seconds (default 3600), snmpd exiting,
#	  or a signal (INT, TERM, HUP);
#	- snmpd not answering within 10 seconds of starting.
# Every way out runs the EXIT trap, which signals snmpd and its pass_persist
# children, waits for them at most 5 seconds, then kills them, and removes
# the scratch directory this run made. The agents end by themselves too, when
# snmpd closes their stdin. The links go with the namespace when its last
# process exits.
#
# The command sees:
#	RIG_ADDRESS        127.0.0.1:PORT (RIG_PORT, default 16161)
#	RIG_COMMUNITY      the v2c read-write community
#	RIG_V3_USER, RIG_V3_AUTH, RIG_V3_PRIV           SHA-256 / AES-128 authPriv
#	RIG_V3_SHA_USER, RIG_V3_SHA_AUTH, RIG_V3_SHA_PRIV   SHA-1 / AES-128 authPriv
#	RIG_BRIDGE, RIG_DIR (state.json, agent.log, snmpd.log), SNMPCONFPATH
#	RIG_LLDP           the LLDP neighbours the switch serves, a JSON file the
#	                   command writes (qbridge_agent.py says its shape); absent,
#	                   the switch serves no LLDP MIB

set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PATH=/usr/sbin:/sbin:/usr/bin:/bin:$PATH
export PATH

port=${RIG_PORT:-16161}
lifetime=${RIG_LIFETIME:-3600}
bridge=br0
port_count=8
community=rig-private
v3_user=rig-sha256
v3_auth=rig-auth-sha256
v3_priv=rig-priv-aes128
v3_sha_user=rig-sha1
v3_sha_auth=rig-auth-sha1
v3_sha_priv=rig-priv-aes128-b

snmpd=${SNMPD:-}
if [ -z "$snmpd" ]; then
	snmpd=$(command -v snmpd 2>/dev/null || echo /usr/sbin/snmpd)
fi
[ -x "$snmpd" ] || { echo "rig: no snmpd at $snmpd" >&2; exit 2; }
command -v snmpget >/dev/null 2>&1 || { echo "rig: no snmpget" >&2; exit 2; }
command -v bridge >/dev/null 2>&1 || { echo "rig: no bridge(8)" >&2; exit 2; }

if [ "$#" -gt 0 ]; then
	[ "$1" = "--" ] || { echo "usage: rig.sh [-- COMMAND...]" >&2; exit 2; }
	shift
fi

# A fresh network namespace holds nothing but lo and the fallback tunnel
# devices (gre0@NONE, sit0@NONE, ...) of whatever tunnel modules are loaded.
# Anything else means this is somebody's real network, where a bridge called
# br0 is not ours to make.
links=$(ip -o link show | awk -F': ' '{print $2}' |
        grep -v -e '^lo$' -e '@NONE$' || true)
if [ -n "$links" ]; then
	echo "rig: this namespace already has links ($(echo $links)); run me" \
	     "under unshare -rn" >&2
	exit 2
fi

dir=$(mktemp -d "${TMPDIR:-/tmp}/switch-rig.XXXXXX")
snmpd_pid=

teardown() {
	status=$?
	trap - EXIT INT TERM HUP
	if [ -n "$snmpd_pid" ]; then
		children=$(ps -o pid= --ppid "$snmpd_pid" 2>/dev/null || true)
		kill "$snmpd_pid" $children 2>/dev/null || true
		waited=0
		while kill -0 "$snmpd_pid" 2>/dev/null && [ "$waited" -lt 25 ]; do
			sleep 0.2
			waited=$((waited + 1))
		done
		kill -9 "$snmpd_pid" $children 2>/dev/null || true
		wait "$snmpd_pid" 2>/dev/null || true
	fi
	if [ -n "${RIG_KEEP:-}" ]; then
		echo "rig: kept $dir"
	else
		case "$dir" in
		"${TMPDIR:-/tmp}"/switch-rig.?*) rm -rf "$dir" ;;
		*) echo "rig: not removing unexpected directory '$dir'" >&2 ;;
		esac
	fi
	exit "$status"
}
trap teardown EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

ip link set lo up
ip link add "$bridge" type bridge vlan_filtering 1
i=1
while [ "$i" -le "$port_count" ]; do
	ip link add "p$i" type dummy
	ip link set "p$i" master "$bridge"
	ip link set "p$i" up
	i=$((i + 1))
done
ip link set "$bridge" up

mkdir "$dir/persist" "$dir/client"
agent="/usr/bin/python3 -I $here/qbridge_agent.py --bridge $bridge --state $dir/state.json --log $dir/agent.log"
cat > "$dir/snmpd.conf" <<EOF
# Written by tests/switch/rig.sh for one run; removed with it.
agentaddress udp:127.0.0.1:$port
sysLocation switch rig
sysContact nobody
sysName switch-rig
dontLogTCPWrappersConnects yes
rwcommunity $community 127.0.0.1
createUser $v3_user SHA-256 "$v3_auth" AES "$v3_priv"
createUser $v3_sha_user SHA "$v3_sha_auth" AES "$v3_sha_priv"
rwuser $v3_user priv
rwuser $v3_sha_user priv
pass_persist .1.3.6.1.2.1.17 $agent --root .1.3.6.1.2.1.17
pass_persist .1.3.6.1.2.1.105 $agent --root .1.3.6.1.2.1.105
pass_persist .1.0.8802.1.1.2 $agent --root .1.0.8802.1.1.2 --lldp $dir/lldp.json
pass_persist .1.3.111.2.802.1.1.13 $agent --root .1.3.111.2.802.1.1.13 --lldp $dir/lldp.json
EOF
# The clients read only this, so a ~/.snmp or /etc/snmp/snmp.conf with
# defaults for real devices cannot change what the test sends; no MIBs are
# loaded, everything is numeric.
cat > "$dir/client/snmp.conf" <<'EOF'
mibs :
EOF

SNMP_PERSISTENT_DIR=$dir/persist
SNMPCONFPATH=$dir/client
MIBS=
export SNMP_PERSISTENT_DIR SNMPCONFPATH MIBS

"$snmpd" -f -C -c "$dir/snmpd.conf" -Lf "$dir/snmpd.log" \
	-p "$dir/snmpd.pid" </dev/null >/dev/null 2>&1 &
snmpd_pid=$!

address=127.0.0.1:$port
tries=0
until snmpget -v2c -c "$community" -t 1 -r 0 -On -Oqv "$address" \
              .1.3.6.1.2.1.1.3.0 >/dev/null 2>&1; do
	if ! kill -0 "$snmpd_pid" 2>/dev/null; then
		echo "rig: snmpd exited while starting; its log:" >&2
		cat "$dir/snmpd.log" >&2 || true
		exit 1
	fi
	tries=$((tries + 1))
	if [ "$tries" -ge 10 ]; then
		echo "rig: snmpd did not answer on $address within 10 s; its log:" >&2
		cat "$dir/snmpd.log" >&2 || true
		exit 1
	fi
	sleep 1
done

RIG_ADDRESS=$address
RIG_COMMUNITY=$community
RIG_V3_USER=$v3_user
RIG_V3_AUTH=$v3_auth
RIG_V3_PRIV=$v3_priv
RIG_V3_SHA_USER=$v3_sha_user
RIG_V3_SHA_AUTH=$v3_sha_auth
RIG_V3_SHA_PRIV=$v3_sha_priv
RIG_BRIDGE=$bridge
RIG_DIR=$dir
RIG_LLDP=$dir/lldp.json
export RIG_LLDP
export RIG_ADDRESS RIG_COMMUNITY RIG_V3_USER RIG_V3_AUTH RIG_V3_PRIV \
       RIG_V3_SHA_USER RIG_V3_SHA_AUTH RIG_V3_SHA_PRIV RIG_BRIDGE RIG_DIR

cat <<EOF
rig: switch $bridge with ports p1..p$port_count, snmpd pid $snmpd_pid
rig: address   udp:$address
rig: v2c       community $community (read-write)
rig: v3        $v3_user auth SHA-256 "$v3_auth" priv AES-128 "$v3_priv"
rig: v3        $v3_sha_user auth SHA "$v3_sha_auth" priv AES-128 "$v3_sha_priv"
rig: logs      $dir/snmpd.log $dir/agent.log
EOF

if [ "$#" -gt 0 ]; then
	set +e
	"$@"
	result=$?
	set -e
	exit "$result"
fi

echo "rig: up for at most $lifetime s; interrupt to tear down"
waited=0
while kill -0 "$snmpd_pid" 2>/dev/null && [ "$waited" -lt "$lifetime" ]; do
	sleep 1
	waited=$((waited + 1))
done
if kill -0 "$snmpd_pid" 2>/dev/null; then
	echo "rig: RIG_LIFETIME of $lifetime s reached; tearing down"
else
	echo "rig: snmpd exited; tearing down" >&2
	exit 1
fi
