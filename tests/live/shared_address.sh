#!/bin/sh
# IPv4 where the provider sells IPv6 only and gives each customer some ports of an address:
# MAP-E and lightweight 4over6 (project.md 10.1210).
#
#     unshare -rnm sh tests/live/shared_address.sh
#
# This namespace is the router. The provider has a relay -- the kernel's own tunnel -- that
# sends IPv4 for 192.0.2.18 to the one IPv6 address RFC 7597's first example works out, and
# a server behind it that says from which address and port it was asked. So what is held to
# the standard is the address the packets leave from, which the relay takes from nobody
# else, and that no port is another customer's.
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
		echo "shared_address.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "shared_address.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/shared_address.sh"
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

join_up wan0 provider
join_up lan0 home
in_ns provider ip addr add 2001:db8:7::1/64 dev far nodad
in_ns provider ip addr add 2001:db8:ffff::1/128 dev lo
in_ns provider ip addr add 198.51.100.1/32 dev lo
in_ns provider ip addr add 198.51.100.2/32 dev lo
# What is delegated to this customer goes to its router.
in_ns provider ip route add 2001:db8:12:3400::/56 via 2001:db8:7::2
if ! in_ns provider ip link add relay type ip6tnl mode ipip6 local 2001:db8:ffff::1 \
	remote 2001:db8:12:3400:0:c000:212:34 encaplimit none 2>/dev/null; then
	skip "no ip6tnl in this kernel"
fi
in_ns provider ip link set relay up
in_ns provider ip route add 192.0.2.18/32 dev relay
in_ns home ip addr add 192.168.7.10/24 dev far
in_ns home ip route add default via 192.168.7.1

cat > "$work/server.py" <<'PY'
# server.py: says to whoever asks, by TCP or UDP, the address and port it was asked from.
import select, socket, time
sockets = []
for address in ("198.51.100.1", "198.51.100.2"):
	tcp = socket.socket(); tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
	tcp.bind((address, 80)); tcp.listen(200)
	sockets.append(tcp)
	for port in (53, 3478):
		udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind((address, port))
		sockets.append(udp)
until = time.time() + 170
while time.time() < until:
	for one in select.select(sockets, [], [], 0.5)[0]:
		if one.type == socket.SOCK_DGRAM:
			_, who = one.recvfrom(64); one.sendto(("%s %d" % who).encode(), who)
		else:
			peer, who = one.accept(); peer.sendall(("%s %d" % who).encode()); peer.close()
PY
eval "inside=\$provider_pid"
nsenter --net="/proc/$inside/ns/net" python3 -I "$work/server.py" > "$work/server.log" 2>&1 &
holders="$holders $!"

# ask.py TIMES: connections by TCP, then as many questions by UDP as a name server gets, then
# ten sockets that each talk to two, as a call does. Says how many were answered, from which addresses, how many of the ports were
# not this customer's, in how many runs they fell, and for how many sockets the two saw
# different ports.
cat > "$work/ask.py" <<'PY'
import socket, sys
times = int(sys.argv[1]); offset, length, number = (int(one) for one in sys.argv[2].split("/"))
below = 16 - offset - length
def ours(port):
	return (not offset or port >> (16 - offset)) and (port >> below) & ((1 << length) - 1) == number
seen = []; moved = 0
for at in range(times):
	s = socket.socket(); s.settimeout(3)
	try:
		s.connect(("198.51.100.1", 80)); seen.append(s.recv(64).decode().split())
	except OSError:
		pass
	s.close()
for at in range(times):
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
	try:
		s.sendto(b"?", ("198.51.100.1", 53)); seen.append(s.recv(64).decode().split())
	except OSError:
		pass
	s.close()
for at in range(10):
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); both = []
	for to in ("198.51.100.1", "198.51.100.2"):
		try:
			s.sendto(b"?", (to, 3478)); both.append(s.recv(64).decode().split())
		except OSError:
			pass
	s.close(); seen += both[:1]; moved += len(both) != 2 or both[0] != both[1]
ports = [int(one[1]) for one in seen if len(one) == 2]
print("answered %d of %d from %s, %d others', %s, %d moved" % (len(ports), 2 * times + 10,
	",".join(sorted({one[0] for one in seen})) or "nowhere", sum(1 for port in ports if not ours(port)),
	"many runs" if len({port >> (16 - offset) for port in ports}) > 20 else "few runs", moved))
PY
ask() { in_ns home timeout 60 python3 -I "$work/ask.py" "$1" "$2"; }
answer() { ask 1 "$1" | cut -d' ' -f1-6; }
ends() { ip -d link show map0 2>/dev/null | sed -n 's/.* remote \([^ ]*\) local \([^ ]*\) .*/\1 \2/p' | head -1; }

cat > "$work/etc/netcfgd.conf" <<'CONF'
interface wan0 {
	config = "2001:db8:7::2/64"
	routes = "default via 2001:db8:7::1"
	forwarding = true
}
device map0 {
	tunnel {
		mode = "map-e"
		parent = "wan0"
	}
}
interface lan0 {
	config = "192.168.7.1/24"
	forwarding = true
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
check "without the provider's rule there is no tunnel" "$(ends)" ""
check "  and the plan says what it waits for" \
	"$("$ncfg" plan 2>&1 | grep -c 'waiting for the provider on wan0 to give its map-e rule')" "1"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"

basic="ealen=16,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,ipv6prefix=2001:db8::,offset=6,psidlen=0,psid=0"
leased() { # $1 key, $2 rule, as the DHCPv6 client's hook writes them
	mkdir -p "$work/run/reported.d/wan0"
	printf '# wan0, from DHCPv6. Written by netcfgd.\n%s=%s \n' "$1" "$2" > "$work/run/reported.d/wan0/.new"
	mv "$work/run/reported.d/wan0/.new" "$work/run/reported.d/wan0/odhcp6c"
}
leased map_e "type=map-e,$basic,br=2001:db8:ffff::1,"
mkdir -p "$work/run/prefixes"
printf '2001:db8:12:3400::/56\n' > "$work/run/prefixes/wan0"
"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
check "with it, the tunnel is between the relay and the address the RFC works out" \
	"$(ends)" "2001:db8:ffff::1 2001:db8:12:3400:0:c000:212:34"
check "  which the uplink has" "$(ip -6 -o addr show dev wan0 | grep -c '2001:db8:12:3400:0:c000:212:34/128')" "1"
check "  the IPv4 address on the tunnel, and IPv4's way out" \
	"$(ip -4 -o addr show map0 | grep -c '192.0.2.18/32') $(ip -4 route show default | grep -c 'dev map0')" "1 1"
check "  and nothing left to do" "$("$ncfg" plan 2>&1 | head -1)" "nothing to do"
check "a host inside is answered" "$(until_is 50 'answered 12 of 12 from 192.0.2.18,' answer 6/8/52)" "answered 12 of 12 from 192.0.2.18,"
check "  each of 210 times, from our ports alone, and by UDP from one port to everybody" \
	"$(ask 100 6/8/52)" "answered 210 of 210 from 192.0.2.18, 0 others', many runs, 0 moved"
check "  the router too" "$(timeout 60 python3 -I "$work/ask.py" 30 6/8/52 | sed 's/few runs/many runs/')" \
	"answered 70 of 70 from 192.0.2.18, 0 others', many runs, 0 moved"
in_ns home ping -c 2 -W 2 198.51.100.1 > "$work/ping" 2>&1 || true
check "  and a ping" "$(grep -c 'bytes from' "$work/ping")" "2"

"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
holders="$holders $daemon"
sleep 2
check "the daemon leaves it as it is" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"
# The provider renumbers: another address and other ports.
in_ns provider ip link del relay
in_ns provider ip link add relay type ip6tnl mode ipip6 local 2001:db8:ffff::1 \
	remote 2001:db8:13:3500:0:c000:213:35 encaplimit none
in_ns provider ip link set relay up
in_ns provider ip route add 192.0.2.19/32 dev relay
in_ns provider ip route add 2001:db8:13:3500::/56 via 2001:db8:7::2
printf '2001:db8:13:3500::/56\n' > "$work/run/prefixes/.new"
mv "$work/run/prefixes/.new" "$work/run/prefixes/wan0"
check "it follows when the provider renumbers" \
	"$(until_is 300 '2001:db8:ffff::1 2001:db8:13:3500:0:c000:213:35' ends)" "2001:db8:ffff::1 2001:db8:13:3500:0:c000:213:35"
check "  addresses, ports and all" "$(until_is 50 'answered 12 of 12 from 192.0.2.19,' answer 6/8/53)" "answered 12 of 12 from 192.0.2.19,"
check "  with none of the old left" "$(ip -o addr | grep -c -e 192.0.2.18 -e 212:34)" "0"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"
kill "$daemon"
wait "$daemon" 2>/dev/null || true

# Lightweight 4over6, its rule on paper, one run of ports, from the uplink's own prefix.
in_ns provider ip link del relay
in_ns provider ip link add relay type ip6tnl mode ipip6 local 2001:db8:ffff::1 \
	remote 2001:db8:7:0:0:c000:214:9 encaplimit none
in_ns provider ip link set relay up
in_ns provider ip route add 192.0.2.20/32 dev relay
sed -i 's|mode = "map-e"|mode = "lw4o6"\n\t\trule = "ipv4prefix=192.0.2.20,ipv6prefix=2001:db8:7::,prefix6len=64,psidlen=6,psid=9216,br=2001:db8:ffff::1"|' \
	"$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
check "lightweight 4over6, by a rule written by hand" "$(ends)" "2001:db8:ffff::1 2001:db8:7::c000:214:9"
check "  is answered" "$(until_is 50 'answered 12 of 12 from 192.0.2.20,' answer 0/6/9)" "answered 12 of 12 from 192.0.2.20,"
check "  from the one run of ports" "$(ask 20 0/6/9)" "answered 50 of 50 from 192.0.2.20, 0 others', few runs, 0 moved"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"

[ "$failures" -eq 0 ] || { tail -20 "$work/daemon.log"; echo "$failures failed"; exit 1; }
echo "shared_address.sh: all passed"
