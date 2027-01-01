#!/bin/sh
# A router passes IPv6 on, and translates it only where it is told to.
#
#     unshare -rn sh tests/live/ipv6_router.sh
#
# project.md 10.1071 and 10.1072. `forwarding = true` set each interface's own flag,
# by which this kernel passes no IPv6 packet, and nothing said so: this asks with a
# connection through the router. And `nat = true` hides the addresses of hosts that
# have their own, where `nat = "ipv4"` does not: the far end says whom it saw.
#
# HOW IT STOPS: each wait is counted, every process is killed by pid in the trap,
# and the rules go with the namespaces.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "ipv6_router.sh: FAIL: $1" >&2
		exit 1
	fi
	echo "ipv6_router.sh: skipping: $1"
	exit 0
}
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"
command -v nsenter >/dev/null 2>&1 || skip "no nsenter"
command -v python3 >/dev/null 2>&1 || skip "no python3"
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net 2>/dev/null)" ]; then
	skip "this sets forwarding; run it under \`unshare -rn\`, as the Makefile does"
fi
ip link set lo up 2>/dev/null || skip "no namespace to run in (unshare -rn)"
[ -d /proc/sys/net/ipv6/conf ] || skip "no IPv6 in this kernel"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-six.XXXXXX")
pids=
cleanup() {
	for pid in $pids; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run" "$work/home"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_STATE_DIR="$work/state"
export NCFG_RESOLV_CONF="$work/resolv.conf" HOME="$work/home"
ncfg="$build/ncfg"

failures=0
check() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "       expected: $3"
		echo "       actual:   $2"
		failures=$((failures + 1))
	fi
}

unshare --net -- sleep 200 &
inside=$!
unshare --net -- sleep 200 &
outside=$!
pids="$inside $outside"
sleep 0.5
on() { # $1 a pid, the rest a command in its namespace
	at=$1
	shift
	nsenter -t "$at" -n "$@"
}
ip link add lan0 type veth peer name eth0 netns "$inside"
ip link add wan0 type veth peer name eth0 netns "$outside"
ip link add other0 type dummy
for end in "$inside 192.168.5 2001:db8:5" "$outside 203.0.113 2001:db8:1"; do
	# shellcheck disable=SC2086 # Three words.
	set -- $end
	on "$1" ip link set lo up
	on "$1" ip addr add "$2.2/24" dev eth0
	on "$1" ip addr add "$3::2/64" dev eth0 nodad
	on "$1" ip link set eth0 up
	on "$1" ip route add default via "$2.1"
	on "$1" ip -6 route add default via "$3::1"
done

# Says, to whoever connects, the address it was asked from.
(exec nsenter -t "$outside" -n python3 -I -c '
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 80)); s.listen(20); s.settimeout(190)
while True:
    c, who = s.accept()
    c.sendall(who[0].replace("::ffff:", "").encode()); c.close()
') &
pids="$pids $!"
ask() { # $1 an address outside: whom it saw, or "none"
	on "$inside" python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET); s.settimeout(2)
try:
    s.connect((sys.argv[1], 80)); print(s.recv(64).decode() or "none")
except OSError:
    print("none")
' "$1"
}
seen() { echo "$(ask 203.0.113.2) $(ask 2001:db8:1::2)"; }
flag() { cat "/proc/sys/net/ipv6/conf/$1/forwarding"; }
flags() { echo "$(flag all) $(flag lan0) $(flag wan0) $(flag other0) $(flag lo) $(flag default)"; }

configure() { # $1 whether it forwards, $2 the uplink's other lines
	cat > "$work/etc/netcfgd.conf" <<CONF
device "other0" { kind = "dummy" }
interface lan0 {
	config = ["192.168.5.1/24", "2001:db8:5::1/64"]
	forwarding = $1
}
interface wan0 {
	config = ["203.0.113.1/24", "2001:db8:1::1/64"]
	forwarding = $1
	$2
}
interface other0 { config = "192.168.9.1/24" }
CONF
	"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
}
settled() { # addresses past their detection, by a first answer
	tries=0
	while [ "$(ask 2001:db8:1::2)" = none ] && [ "$tries" -lt 5 ]; do
		tries=$((tries + 1))
		sleep 1
	done
}

forced=
[ ! -e /proc/sys/net/ipv6/conf/lo/force_forwarding ] || forced=1

configure true ''
settled
check "a router passes both families on" "$(seen)" "192.168.5.2 2001:db8:5::2"
if [ -z "$forced" ]; then
	check "  by the kernel's one switch, every other interface a host as before" "$(flags)" "1 1 1 0 0 0"
fi
check "  with nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"
check "  and the plan says who else passes it" \
	"$("$ncfg" plan 2>/dev/null | grep -c 'lets IPv6 pass through other0 as well')" "1"

# As every version before this one left it.
if [ -z "$forced" ]; then
	echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
	echo 1 > /proc/sys/net/ipv6/conf/lan0/forwarding
	echo 1 > /proc/sys/net/ipv6/conf/wan0/forwarding
	check "the interfaces' own flags alone pass nothing" "$(ask 2001:db8:1::2)" "none"
	check "  which the plan sees" "$("$ncfg" plan 2>/dev/null | grep -c 'sysctl.set_forwarding')" "2"
	"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
	check "  and puts right" "$(seen)" "192.168.5.2 2001:db8:5::2"
fi

configure true 'nat = true'
check "\`nat = true\` translates both" "$(seen)" "203.0.113.1 2001:db8:1::1"
configure true 'nat = "ipv4"'
check "\`nat = \"ipv4\"\` leaves IPv6 its own address" "$(seen)" "203.0.113.1 2001:db8:5::2"
check "  and is read back as it is" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"
configure true 'nat = true'
check "and back again" "$(seen)" "203.0.113.1 2001:db8:1::1"

configure false ''
check "no interface forwarding, nothing is passed on" "$(seen)" "none none"
if [ -z "$forced" ]; then
	check "  and the switch is off" "$(flags)" "0 0 0 0 0 0"
fi

# An operator's own switch is not netcfgd's to turn off.
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
configure true ''
configure false ''
check "one that somebody else switched on stays" "$(flag all) $(flag other0)" "1 1"

if [ "$failures" -ne 0 ]; then
	sed 's/^/apply: /' "$work/apply"
	"$ncfg" plan 2>/dev/null | sed 's/^/plan: /'
	echo "ipv6_router.sh: $failures check(s) failed"
	exit 1
fi
echo "ipv6_router.sh: all checks passed"
