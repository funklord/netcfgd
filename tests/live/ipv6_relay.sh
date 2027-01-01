#!/bin/sh
# One /64 from the provider, shared by the hosts of two LANs (project.md 10.1179).
#
#     unshare -rnm sh tests/live/ipv6_relay.sh
#
# This namespace is the router. The provider is one that says its /64 on the link and
# delegates nothing: it asks for each address there before it sends to it, as any router
# does, and has a host on the internet behind it. One host is on each LAN, taking whatever
# address its own kernel makes of what it hears. Then the uplink is a modem's, where nobody
# says anything and nobody is asked.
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
		echo "ipv6_relay.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "ipv6_relay.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/ipv6_relay.sh"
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
	for pid in $holders $(cat "$work/run/ipv6_relay/between.pid" 2>/dev/null); do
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
for name in home guest provider; do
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
join_up wan0 provider
in_ns provider ip addr add 2001:db8:7::1/64 dev far nodad
in_ns provider ip addr add 2001:db8:99::1/128 dev lo
in_ns provider sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'

cat > "$work/provider.py" <<'PY'
# provider.py MODE: says to whoever connects the address it was asked from; and in mode `says`
# is a router that tells its /64, on being asked and every five seconds.
import select, socket, struct, sys, time
server = socket.socket(socket.AF_INET6)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("::", 80)); server.listen(20)
raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
index = socket.if_nametoindex("far")
raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, "ff02::2") + struct.pack("@I", index))
told = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0xc8, 1800, 0, 0)
told += struct.pack("!BBBBIII16s", 3, 4, 64, 0xc0, 86400, 14400, 0, socket.inet_pton(socket.AF_INET6, "2001:db8:7::"))
told += struct.pack("!BBHI16s", 25, 3, 0, 1800, socket.inet_pton(socket.AF_INET6, "2001:db8:7::1"))
until, said = time.time() + 170, 0
while time.time() < until:
	ready, _, _ = select.select([server, raw], [], [], 0.5)
	asked = False
	if raw in ready:
		asked = raw.recv(2048)[0] == 133
	if sys.argv[1] == "says" and (asked or time.time() - said > 5):
		try:
			raw.sendto(told, ("ff02::1", 0, 0, index))
			said = time.time()
		except OSError:
			pass
	if server in ready:
		peer, who = server.accept()
		peer.sendall(who[0].encode()); peer.close()
PY
start_provider() {
	eval "inside=\$provider_pid"
	nsenter --net="/proc/$inside/ns/net" python3 -I "$work/provider.py" "$1" > "$work/provider.log" 2>&1 &
	provider_program=$!
	holders="$holders $provider_program"
}
start_provider says
join_up lan0 home
join_up guest0 guest

ask() { # $1 whose, or "router"; $2 an address: whom it saw there, or "none"
	if [ "$1" = router ]; then set -- "" "$2"; else set -- "in_ns $1" "$2"; fi
	# shellcheck disable=SC2086 # Two words, or none.
	$1 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET6); s.settimeout(5)
try:
	s.connect((sys.argv[1], 80)); print(s.recv(64).decode() or "none")
except OSError:
	print("none")
' "$2"
}
address() { # $1 whose: its address of the provider's /64, settled
	in_ns "$1" ip -6 -o addr show dev far scope global -tentative -deprecated |
		sed -n 's|.* inet6 \(2001:db8:7:[^/]*\)/.*|\1|p' | head -1
}
has_address() { [ -n "$(address "$1")" ] && echo yes || echo no; }
ways() { in_ns "$1" ip -6 route show default | grep -c via || true; }
pinged() { # $1 whose, or router; $2 an address; $3 the address to ask from, or any
	if [ "$1" = router ]; then set -- "" "$2" "${3:-::}"; else set -- "in_ns $1" "$2" "${3:-::}"; fi
	# shellcheck disable=SC2086
	$1 python3 -I -c '
import socket, struct, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_ICMPV6, 1, struct.pack("8I", *([0xffffffff] * 4 + [0xfffffffd] + [0xffffffff] * 3)))
s.bind((sys.argv[2], 0))
end = time.time() + 6
got = "no"
while got == "no" and time.time() < end:
	try:
		s.sendto(struct.pack("!BBHHH", 128, 0, 0, 7, 7), (sys.argv[1], 0))
		s.settimeout(0.5)
		if s.recvfrom(100)[1][0] == sys.argv[1]:
			got = "yes"
	except OSError:
		time.sleep(0.1)
print(got)
' "$2" "$3"
}
routes() { ip -6 route show proto 111 | wc -l; }

configure() { # $1 what `global` holds, $2 the uplink's `config`, $3 its other lines
	cat > "$work/etc/netcfgd.conf" <<CONF
global { $1 }
interface wan0 {
	config = $2
	forwarding = true
	$3
}
interface lan0 {
	config = "192.168.7.1/24"
	forwarding = true
}
interface guest0 {
	config = "192.168.8.1/24"
	forwarding = true
}
CONF
	"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
}
relay='ipv6_relay {
	uplink = "wan0"
	lan = ["lan0", "guest0"]
}'

configure "" '"slaac"' ""
sleep 2
check "with nothing asked for, a host has no address" "$(has_address home)" "no"
configure "$relay" '"slaac"' ""
check "with the relay it makes itself one in the provider's /64" "$(until_is 80 yes has_address home)" "yes"
check "  and so does one on the other LAN" "$(until_is 80 yes has_address guest)" "yes"
check "  with this router as the way out" "$(ways home)" "1"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"
home=$(address home)
guest=$(address guest)
check "the internet sees the host's own address" "$(ask home 2001:db8:99::1)" "$home"
check "  and the other LAN's" "$(ask guest 2001:db8:99::1)" "$guest"
check "the provider's router in the /64 is reached" "$(ask home 2001:db8:7::1)" "$home"
check "a host on the internet reaches the LAN's by itself" "$(pinged provider "$home")" "yes"
check "one LAN's host reaches the other's" "$(pinged home "$guest")" "yes"
check "this router reaches them" "$(pinged router "$home") $(pinged router "$guest")" "yes yes"
mine=$(ip -6 -o addr show dev wan0 scope global | sed -n 's|.* inet6 \([^/]*\)/.*|\1|p' | head -1)
check "  and is reached at its own address in the /64" "$(pinged home "$mine")" "yes"
check "each has one route" "$(ip -6 route show proto 111 | sort)" \
	"$(printf '%s dev lan0 metric 1024 pref medium\n%s dev guest0 metric 1024 pref medium\n' "$home" "$guest" | sort)"

refused() { in_ns "$1" ip -6 -o addr show dev far | grep -c "$2.*dadfailed" || true; }
in_ns home ip addr add 2001:db8:7::1/64 dev far
check "an address the provider's router has is not to be taken on a LAN" "$(until_is 40 1 refused home 2001:db8:7::1/)" "1"
in_ns home ip addr del 2001:db8:7::1/64 dev far
in_ns home ip addr add 2001:db8:7::77/64 dev far
sleep 2
in_ns guest ip addr add 2001:db8:7::77/64 dev far
check "  nor one the other LAN's host has" "$(until_is 40 1 refused guest 2001:db8:7::77/)" "1"
in_ns provider ip addr add 2001:db8:7::77/64 dev far
check "  nor by the provider's side" "$(in_ns provider sh -c 'sleep 2; ip -6 -o addr show dev far' | grep -c '::77/.*dadfailed')" "1"
in_ns provider ip addr del 2001:db8:7::77/64 dev far
in_ns guest ip addr del 2001:db8:7::77/64 dev far
in_ns home ip addr del 2001:db8:7::77/64 dev far

ip link set wan0 down
check "the uplink down, the hosts are told there is no way out" "$(until_is 90 0 ways home)" "0"
ip link set wan0 up
check "  and up again, that there is" "$(until_is 120 1 ways home)" "1"
check "  and it leads there" "$(until_is 50 "$home" ask home 2001:db8:99::1)" "$home"

configure "" '"slaac"' ""
check "taken out, no route is left" "$(until_is 30 0 routes)" "0"
check "  and the hosts are told" "$(until_is 30 0 ways home)" "0"
check "  and nothing runs" "$([ -e "$work/run/ipv6_relay/between.pid" ] && echo left || echo gone)" "gone"

# A modem's link: nobody asks for a neighbour on it, and no router says anything. Both ends
# have one hardware address, since without neighbours each sends to its own.
kill "$provider_program" 2>/dev/null || true
mac=$(ip -o link show dev wan0 | sed -n 's|.*link/ether \([^ ]*\) .*|\1|p')
in_ns provider sh -c "ip link set far arp off; ip link set far address $mac"
ip link set wan0 arp off
start_provider silent
# As hosts that come to this network now, and not with what the last one said of its /64.
for name in home guest; do
	in_ns "$name" sh -c 'ip link set far down; ip link set far up'
done
configure "$relay" '"2001:db8:7::2/64"' 'routes = ["default via 2001:db8:7::1"]'
check "behind a modem that says nothing, a host has a way out too" "$(until_is 90 1 ways home)" "1"
check "  and an address" "$(until_is 40 yes has_address home) $(until_is 40 yes has_address guest)" "yes yes"
home=$(address home)
guest=$(address guest)
check "  the internet's to answer" "$(until_is 30 "$home" ask home 2001:db8:99::1)" "$home"
check "  on both LANs" "$(until_is 30 "$guest" ask guest 2001:db8:99::1)" "$guest"
# From the internet: beyond a modem nobody else has an address in the /64.
check "  and to begin with" "$(pinged provider "$guest" 2001:db8:99::1)" "yes"
check "  with the /64 itself the first LAN's" "$(ip -6 route show 2001:db8:7::/64 proto 111 | cut -d' ' -f1-3)" \
	"2001:db8:7::/64 dev lan0"
relay_pid=$(cat "$work/run/ipv6_relay/between.pid")
kill -9 "$relay_pid"
check "killed outright, its routes go with it" "$(until_is 30 0 routes)" "0"
check "  and the plan starts it again" "$("$ncfg" plan 2>/dev/null | grep -c 'backend.start')" "1"

if [ "$failures" -ne 0 ]; then
	sed 's/^/relay: /' "$work"/run/ipv6_relay/between.log 2>/dev/null || true
	sed 's/^/apply: /' "$work/apply"
	ip -6 route show | sed 's/^/route: /'
	echo "ipv6_relay.sh: $failures check(s) failed"
	exit 1
fi
echo "ipv6_relay.sh: all checks passed"
