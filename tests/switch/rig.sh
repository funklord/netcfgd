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
#
# With RIG_LLDPD=1 the switch's LLDP is real instead (project.md 10.1118): p3
# is a veth whose other end is eth0 in a peer namespace of its own, snmpd is
# an AgentX master, and two lldpd run -- the switch's, as snmpd's AgentX
# subagent serving LLDP-MIB for the ports, and the peer's on eth0, named
# peer-host, eth0 aliased "uplink of peer" (so its port ID is the name eth0)
# and its MAC 02:00:5e:00:00:99. No fixture: RIG_LLDP is not set.
#
# The switch has 16 ports then, and p3 the ifIndex 16. lldpd numbers a port
# in LLDP-MIB by its ifIndex, where the MIB says bridge port, so p3's rows
# carry 16, and bridge port 16 is p16: a manager that takes the number for a
# bridge port names the wrong port, and only one that reads lldpd's own
# local port row names p3. Without this, which numbers collide would depend
# on how many fallback tunnel devices the host's modules put in a namespace.
#
# lldpd drops to _lldpd, so the namespace needs that uid mapped; `unshare
# -rn` maps root alone, and this mode is run under
#
#	unshare --map-users=auto --map-groups=auto --map-user=0 --map-group=0 -n
#
# Each lldpd has its own control socket (-u) in the rig's directory and reads
# no configuration of the host's (-O); lldpcli is replaced by
# lldpd_resume.py (-L), which says why. The command also sees
#	RIG_LLDPD_PEER_PID   the peer's lldpd, to stop it
#	RIG_LLDPD_PEER_NS    a process in the peer namespace, for nsenter -t
# Both lldpd and the namespace's holder are stopped by the EXIT trap, and
# each is started with a parent-death signal (setpriv --pdeathsig KILL), so a
# rig killed outright, where no trap runs, takes them with it.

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
lldpd_mode=${RIG_LLDPD:-}
if [ -n "$lldpd_mode" ]; then
	port_count=16
	command -v lldpd >/dev/null 2>&1 || { echo "rig: RIG_LLDPD and no lldpd" >&2; exit 2; }
	# Only root mapped: lldpd's drop to _lldpd would fail at its start.
	if [ "$(wc -l < /proc/self/uid_map)" -lt 2 ]; then
		echo "rig: RIG_LLDPD needs _lldpd's uid mapped; run me under unshare" \
		     "--map-users=auto --map-groups=auto --map-user=0 --map-group=0 -n" >&2
		exit 2
	fi
fi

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
lldpd_pids=
peer_ns_pid=

# stop PID...: TERM each and its children, wait at most 5 s, then KILL.
stop() {
	children=
	for pid in "$@"; do
		children="$children $(ps -o pid= --ppid "$pid" 2>/dev/null || true)"
	done
	kill "$@" $children 2>/dev/null || true
	waited=0
	for pid in "$@"; do
		while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt 25 ]; do
			sleep 0.2
			waited=$((waited + 1))
		done
	done
	kill -9 "$@" $children 2>/dev/null || true
	for pid in "$@"; do
		wait "$pid" 2>/dev/null || true
	done
}

teardown() {
	status=$?
	trap - EXIT INT TERM HUP
	if [ -n "$lldpd_pids$peer_ns_pid" ]; then
		stop $lldpd_pids $peer_ns_pid
	fi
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
if [ -n "$lldpd_mode" ]; then
	# The peer's namespace, held by a sleep no longer than the rig's own life.
	setpriv --pdeathsig KILL unshare -n sleep "$((lifetime + 60))" &
	peer_ns_pid=$!
	tries=0
	while [ "$(readlink "/proc/$peer_ns_pid/ns/net" 2>/dev/null)" = "$(readlink /proc/self/ns/net)" ]; do
		tries=$((tries + 1))
		[ "$tries" -lt 50 ] || { echo "rig: the peer namespace did not appear" >&2; exit 1; }
		sleep 0.1
	done
fi
i=1
while [ "$i" -le "$port_count" ]; do
	if [ -n "$lldpd_mode" ] && [ "$i" -eq 3 ]; then
		ip link add "p$i" index "$port_count" type veth peer name eth0 netns "$peer_ns_pid"
		nsenter -t "$peer_ns_pid" -n sh -c 'ip link set lo up &&
			ip link set eth0 address 02:00:5e:00:00:99 &&
			ip link set eth0 alias "uplink of peer" && ip link set eth0 up'
	else
		ip link add "p$i" type dummy
	fi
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
EOF
if [ -n "$lldpd_mode" ]; then
	cat >> "$dir/snmpd.conf" <<EOF
master agentx
agentXSocket unix:$dir/agentx
EOF
else
	cat >> "$dir/snmpd.conf" <<EOF
pass_persist .1.0.8802.1.1.2 $agent --root .1.0.8802.1.1.2 --lldp $dir/lldp.json
pass_persist .1.3.111.2.802.1.1.13 $agent --root .1.3.111.2.802.1.1.13 --lldp $dir/lldp.json
EOF
fi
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
if [ -n "$lldpd_mode" ]; then
	# snmpd made its AgentX socket before it answered; lldpd retries a
	# missing one only every 15 s, so it is not started before it.
	[ -S "$dir/agentx" ] || { echo "rig: snmpd made no AgentX socket" >&2; exit 1; }
	: > "$dir/lldpd.conf"
	LLDP_RIG_NAME=switch-rig setpriv --pdeathsig KILL lldpd -d -k -S "switch rig" -I 'p*' -x -X "$dir/agentx" \
		-L "$here/lldpd_resume.py" -u "$dir/lldpd-switch.socket" -O "$dir/lldpd.conf" \
		</dev/null >"$dir/lldpd-switch.log" 2>&1 &
	lldpd_pids=$!
	LLDP_RIG_NAME=peer-host setpriv --pdeathsig KILL nsenter -t "$peer_ns_pid" -n lldpd -d -k -S "peer of the switch rig" \
		-I eth0 -L "$here/lldpd_resume.py" -u "$dir/lldpd-peer.socket" -O "$dir/lldpd.conf" \
		</dev/null >"$dir/lldpd-peer.log" 2>&1 &
	RIG_LLDPD_PEER_PID=$!
	RIG_LLDPD_PEER_NS=$peer_ns_pid
	lldpd_pids="$lldpd_pids $RIG_LLDPD_PEER_PID"
	export RIG_LLDPD_PEER_PID RIG_LLDPD_PEER_NS
else
	RIG_LLDP=$dir/lldp.json
	export RIG_LLDP
fi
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
[ -z "$lldpd_mode" ] || echo "rig: lldpd     switch pid ${lldpd_pids% *}, peer pid $RIG_LLDPD_PEER_PID, logs $dir/lldpd-*.log"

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
