#!/bin/sh
# IPv4 where the provider sells IPv6 only: a DS-Lite tunnel (project.md 10.1180).
#
#     unshare -rnm sh tests/live/ds_lite.sh
#
# This namespace is the router. The provider is IPv6 and nothing else on the link, with a
# DS-Lite gateway behind it -- the kernel's own tunnel -- where IPv4 comes out to a server.
# The gateway's name comes as a DHCPv6 client's hook reports it, and is looked up in a hosts
# file bound over /etc/hosts. A host with IPv4 only is on the LAN. Then the daemon runs, the
# provider names another gateway, and the tunnel is to follow.
#
# WHAT IT LEAVES: nothing, and it deletes nothing. Its files are on a tmpfs mounted in
# its own mount namespace (the `m`), which goes with the last process in it.
#
# HOW IT STOPS: every wait is counted, each python program has a time of its own, the
# namespace holders are `sleep 180`, and the EXIT trap kills what is left by pid.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "ds_lite.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "ds_lite.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/ds_lite.sh"
for tool in ip python3 nsenter unshare timeout mount; do
	command -v "$tool" >/dev/null 2>&1 || skip "$tool is not installed"
done
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"
[ -d /proc/sys/net/ipv6/conf ] || skip "no IPv6 in this kernel"
[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt 2>/dev/null || echo unknown)" ] ||
	skip "it wants a mount namespace of its own: unshare -rnm"
work=/mnt
mount -t tmpfs -o size=8m tmpfs "$work" 2>/dev/null || skip "no tmpfs could be mounted for its files"
# Of this run alone: a process is found by its configuration's path, and two runs at once
# would find each other's.
work="$work/$$"

ncfg="$build/ncfg"
mkdir -p "$work/etc" "$work/run" "$work/state"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_STATE_DIR="$work/state"
export NCFG_RESOLV_CONF="$work/resolv.conf"
holders=
cleanup() {
	for pid in $holders; do
		kill "$pid" 2>/dev/null || true
	done
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

failures=0
check() {
	if [ "$2" = "$3" ]; then
		printf 'ok   %s\n' "$1"
	else
		printf 'FAIL %s\n       expected: %s\n       actual:   %s\n' "$1" "$3" "$2"
		failures=$((failures + 1))
	fi
}
until_is() { # $1 tenths of a second, $2 what is wanted, then the command: its last answer
	tries=$1
	want=$2
	shift 2
	got=$("$@")
	while [ "$got" != "$want" ] && [ "$tries" -gt 0 ]; do
		tries=$((tries - 1))
		sleep 0.1
		got=$("$@")
	done
	echo "$got"
}

own=$(readlink /proc/$$/ns/net)
ip link set lo up
for name in home provider; do
	unshare -n sleep 180 &
	pid=$!
	holders="$holders $pid"
	eval "${name}_pid=$pid"
	n=0
	while [ "$(readlink "/proc/$pid/ns/net" 2>/dev/null)" = "$own" ] && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
done
in_ns() { # $1 whose, then the command
	eval "inside=\$${1}_pid"
	shift
	nsenter --net="/proc/$inside/ns/net" "$@"
}
join_up() { # $1 this side, $2 whose
	eval "inside=\$${2}_pid"
	ip link add "$1" type veth peer name far
	ip link set far netns "$inside"
	in_ns "$2" sh -c "echo 1 > /proc/sys/net/ipv6/conf/far/accept_ra; ip link set lo up; ip link set far up"
}

printf '127.0.0.1 localhost\n2001:db8:99::1 aftr.netcfgd.test\n2001:db8:99::2 aftr2.netcfgd.test\n' > "$work/hosts"
mount --bind "$work/hosts" /etc/hosts 2>/dev/null || skip "cannot bind over /etc/hosts: unshare -rnm"
[ "$(getent hosts aftr.netcfgd.test | cut -d' ' -f1)" = 2001:db8:99::1 ] ||
	skip "this resolver does not read /etc/hosts for names"

join_up wan0 provider
join_up lan0 home
in_ns provider ip addr add 2001:db8:7::1/64 dev far nodad
in_ns provider ip addr add 2001:db8:99::1/128 dev lo
in_ns provider ip addr add 2001:db8:99::2/128 dev lo
in_ns provider ip addr add 198.51.100.1/32 dev lo
# The gateway keeps customers apart by their IPv6 address: here is one customer, and what
# comes in by either of its addresses goes back the way it came last.
if ! in_ns provider ip link add gw1 type ip6tnl mode ipip6 local 2001:db8:99::1 remote 2001:db8:7::2 \
	encaplimit none 2>/dev/null; then
	skip "no ip6tnl in this kernel"
fi
in_ns provider ip link add gw2 type ip6tnl mode ipip6 local 2001:db8:99::2 remote 2001:db8:7::2 encaplimit none
in_ns provider ip link set gw1 up
in_ns provider ip link set gw2 up
in_ns provider ip route add 192.168.7.0/24 dev gw1
in_ns home ip addr add 192.168.7.10/24 dev far
in_ns home ip route add default via 192.168.7.1

cat > "$work/server.py" <<'PY'
# server.py: says to whoever connects the address it was asked from.
import socket, time
server = socket.socket(socket.AF_INET)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("198.51.100.1", 80)); server.listen(20); server.settimeout(0.5)
until = time.time() + 170
while time.time() < until:
	try:
		peer, who = server.accept()
	except socket.timeout:
		continue
	peer.sendall(who[0].encode()); peer.close()
PY
eval "inside=\$provider_pid"
nsenter --net="/proc/$inside/ns/net" python3 -I "$work/server.py" > "$work/server.log" 2>&1 &
holders="$holders $!"

ask() { # from the host on the LAN: whom the server on the internet saw, or "none"
	in_ns home python3 -I -c '
import socket
s = socket.socket(); s.settimeout(3)
try:
	s.connect(("198.51.100.1", 80)); print(s.recv(64).decode() or "none")
except OSError:
	print("none")
'
}
headers() { # the first IPv6 header after the address of what the router sends its gateway
	eval "inside=\$provider_pid"
	nsenter --net="/proc/$inside/ns/net" timeout 5 python3 -I -c '
import socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86dd))
s.bind(("far", 0x86dd)); s.settimeout(4)
end = time.time() + 4
while time.time() < end:
	packet = s.recv(2048)
	if packet[24:40] == socket.inet_pton(socket.AF_INET6, "2001:db8:99::1"):
		print(packet[6]); break
' > "$work/headers" &
	watching=$!
	sleep 0.5
	ask > /dev/null
	wait "$watching"
	cat "$work/headers"
}
far_end() { ip -d link show ds0 2>/dev/null | sed -n 's/.* remote \([^ ]*\) .*/\1/p' | head -1; }

cat > "$work/etc/netcfgd.conf" <<'CONF'
interface wan0 {
	config = "2001:db8:7::2/64"
	routes = "default via 2001:db8:7::1"
	forwarding = true
}
device ds0 {
	tunnel {
		mode = "ds-lite"
		parent = "wan0"
	}
}
interface lan0 {
	config = "192.168.7.1/24"
	forwarding = true
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
check "without a gateway named there is no tunnel" "$(far_end)" ""
check "  and the plan says what it waits for" \
	"$("$ncfg" plan 2>&1 | grep -c 'waiting for the provider on wan0 to name its DS-Lite gateway')" "1"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"

named() { # what a DHCPv6 client's hook reports, as odhcp6c's writes it
	mkdir -p "$work/run/reported.d/wan0"
	printf '# wan0, from DHCPv6. Written by netcfgd.\naftr=%s\n' "$1" > "$work/run/reported.d/wan0/.new"
	mv "$work/run/reported.d/wan0/.new" "$work/run/reported.d/wan0/odhcp6c"
}
named aftr.netcfgd.test
"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
check "named, the tunnel goes to it" "$(far_end)" "2001:db8:99::1"
check "  with the address RFC 6333 gives this end" "$(ip -4 -o addr show ds0 | grep -c '192.0.0.2/29')" "1"
check "  and IPv4's way out through it" "$(ip -4 route show default | grep -c 'dev ds0')" "1"
check "a host with IPv4 only reaches the internet, by its own address" "$(until_is 50 192.168.7.10 ask)" "192.168.7.10"
check "  in packets a gateway takes: IPv4 straight after IPv6" "$(headers)" "4"
check "  at the full size the link leaves" "$(cat /proc/sys/net/ipv4/conf/ds0/forwarding) $(ip -o link show ds0 | sed -n 's/.* mtu \([0-9]*\) .*/\1/p')" "1 1460"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"

"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
holders="$holders $daemon"
sleep 2
in_ns provider ip route replace 192.168.7.0/24 dev gw2
check "the provider's old gateway no longer answers" "$(ask)" "none"
named aftr2.netcfgd.test
check "the daemon follows the name it gives now" "$(until_is 700 2001:db8:99::2 far_end)" "2001:db8:99::2"
check "  and says so" "$(grep -c 'ds0: its far end moved from 2001:db8:99::1 to 2001:db8:99::2' "$work/daemon.log")" "1"
check "  and the host is on the internet again" "$(until_is 50 192.168.7.10 ask)" "192.168.7.10"
check "  with the address and the way out kept" \
	"$(ip -4 -o addr show ds0 | grep -c 192.0.0.2/29) $(ip -4 route show default | grep -c 'dev ds0')" "1 1"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"

own() { ip -d link show ds0 2>/dev/null | sed -n 's/.* local \([^ ]*\) .*/\1/p' | head -1; }
check "the tunnel sends from the uplink's address" "$(own)" "2001:db8:7::2"
ip addr add 2001:db8:7::3/64 dev wan0 nodad
ip addr del 2001:db8:7::2/64 dev wan0
check "  and from its new one when the provider renumbers" "$(until_is 700 2001:db8:7::3 own)" "2001:db8:7::3"

[ "$failures" -eq 0 ] || { tail -20 "$work/daemon.log"; echo "$failures failed"; exit 1; }
echo "ds_lite.sh: all passed"
