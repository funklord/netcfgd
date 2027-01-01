#!/bin/sh
# IPv4 where the provider has IPv6 only and a NAT64 of its own (project.md 10.1181).
#
#     unshare -rnm sh tests/live/clat.sh
#
# This namespace is the router: IPv6 alone on its uplink, a host with IPv4 alone behind it.
# In the provider's the "internet's" server has the IPv6 address a NAT64 would have given
# it, so what the router makes of a packet is judged by another kernel's own TCP, UDP and
# ICMP: every checksum, fragment and "too big". The provider's prefix comes from the DNS
# first, and then from its router, which says another.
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
		echo "clat.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "clat.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/clat.sh"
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

printf '127.0.0.1 localhost\n64:ff9b::c000:aa ipv4only.arpa\n' > "$work/hosts"
mount --bind "$work/hosts" /etc/hosts 2>/dev/null || skip "cannot bind over /etc/hosts: unshare -rnm"
[ -c /dev/net/tun ] || skip "no /dev/net/tun"

join_up wan0 provider
join_up lan0 home
in_ns provider sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
in_ns provider ip addr add 2001:db8:7::1/64 dev far nodad
in_ns provider ip addr add fe80::1/64 dev far nodad
in_ns provider ip addr add 64:ff9b::c633:6401/128 dev lo
in_ns provider ip addr add 2001:db8:64::c633:6401/128 dev lo
in_ns home ip addr add 192.168.7.10/24 dev far
in_ns home ip route add default via 192.168.7.1

cat > "$work/server.py" <<'PY'
# server.py: by TCP, says who asks and how much of theirs it read, with a sum of it; by UDP,
# sends back what it was sent.
import select, socket, time, zlib
tcp = socket.socket(socket.AF_INET6)
tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp.bind(("::", 80)); tcp.listen(20)
udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
udp.bind(("::", 81))
until = time.time() + 170
while time.time() < until:
	ready, _, _ = select.select([tcp, udp], [], [], 0.5)
	if udp in ready:
		data, how, _, who = udp.recvmsg(65535, 256)
		udp.sendmsg([data], how, 0, who)
	if tcp in ready:
		peer, who = tcp.accept()
		peer.settimeout(8)
		size = int(peer.recv(8)); got = b""
		try:
			while len(got) < size:
				more = peer.recv(65536)
				if not more:
					break
				got += more
			peer.sendall(("%s %d %08x" % (who[0], len(got), zlib.crc32(got))).encode().ljust(64))
			peer.sendall(got)
		except OSError:
			pass
		peer.close()
PY
eval "inside=\$provider_pid"
nsenter --net="/proc/$inside/ns/net" python3 -I "$work/server.py" > "$work/server.log" 2>&1 &
holders="$holders $!"

cat > "$work/ask.py" <<'PY'
# ask.py HOW SIZE: from the host on the LAN, SIZE octets there and back; whom the server saw.
import os, socket, sys, zlib
how, size = sys.argv[1], int(sys.argv[2])
data = os.urandom(size)
try:
	if how == "tcp":
		s = socket.create_connection(("198.51.100.1", 80), 3)
		s.settimeout(8)
		s.sendall(b"%8d" % size); s.sendall(data)
		said = b""
		while len(said) < 64 + size:
			more = s.recv(65536)
			if not more:
				break
			said += more
		who, count, crc = said[:64].decode().split()
		right = int(count) == size and int(crc, 16) == zlib.crc32(data) and said[64:] == data
	else:
		s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
		s.setsockopt(socket.IPPROTO_IP, 10, 0 if how == "udp" else 2)
		who, right = "", False
		for _ in range(4):
			try:
				s.sendto(data, ("198.51.100.1", 81)); right = s.recv(65535) == data; break
			except socket.timeout:
				pass
			except OSError as why:
				who = str(why.errno)
	if how == "tcp":
		print(":".join(socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, who)).split(":")[:3]), end=" ")
	print("whole" if right else "not whole")
except (OSError, ValueError) as why:
	print("none")
PY
ask() { in_ns home timeout 25 python3 -I "$work/ask.py" "$@"; }

cat > "$work/advertise.py" <<'PY'
# advertise.py: the router on the uplink says its NAT64 prefix (RFC 8781), three times.
import socket, struct, time
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
index = socket.if_nametoindex("far")
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
s.bind(("fe80::1", 0, 0, index))
prefix = socket.inet_pton(socket.AF_INET6, "2001:db8:64::")[:12]
said = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + struct.pack("!BBH", 38, 2, 1800) + prefix
for _ in range(3):
	s.sendto(said, ("ff02::1", 0, 0, index)); time.sleep(0.3)
PY

cat > "$work/etc/netcfgd.conf" <<'CONF'
interface wan0 {
	config = "2001:db8:7::2/64"
	routes = "default via 2001:db8:7::1"
	forwarding = true
}
device clat0 {
	tunnel {
		mode = "464xlat"
		parent = "wan0"
	}
}
interface lan0 {
	config = "192.168.7.1/24"
	forwarding = true
}
firewall {
	input {
		policy = "accept"
	}
	forward {
		policy = "drop"
		accept "established" { state = ["established", "related"] }
		accept "lan" { interface = "lan0" }
		accept "clat0" { interface = "clat0" }
	}
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
six() { ip -6 route show proto 112 | sed -n 's/^\(2001:db8:7::*[^ ]*\) dev clat0.*/\1/p'; }
is_there() { [ -n "$(six)" ] && echo yes || echo no; }
check "the device is made, with the address set aside for this" \
	"$(ip -4 -o addr show clat0 2>/dev/null | grep -c '192.0.0.2/29')" "1"
check "  and IPv4's way out by it" "$(ip -4 route show default | grep -c 'dev clat0')" "1"
check "  and an address in the uplink's network that is it on the outside" "$(until_is 100 yes is_there)" "yes"
check "  and nothing left to do" "$("$ncfg" plan 2>/dev/null | head -1)" "nothing to do"
check "a host with IPv4 only reaches the internet, from the provider's network" "$(until_is 3 "2001:db8:7 whole" ask tcp 100)" "2001:db8:7 whole"
check "  with a megabyte each way" "$(ask tcp 1000000)" "2001:db8:7 whole"
check "  by UDP" "$(ask udp 100)" "whole"
check "  in packets that are cut on the way" "$(ask udp 5000)" "whole"
check "  and by ping" "$(in_ns home ping -c 1 -W 3 198.51.100.1 2>/dev/null | grep -c ' 0% packet loss')" "1"
check "this machine itself does as well" "$(timeout 25 python3 -I "$work/ask.py" tcp 100)" "2001:db8:7 whole"

ip link set wan0 mtu 1400
in_ns provider ip link set far mtu 1400
sleep 6
check "over a link that takes less, a megabyte each way" "$(ask tcp 1000000)" "2001:db8:7 whole"
check "  a packet that may not be cut is refused, and its sender told by how much" \
	"$(in_ns home ip route flush cache; in_ns home ping -M do -s 1400 -c 1 -W 3 198.51.100.1 2>/dev/null | grep -c 'mtu = 1372\|mtu=1372')" "1"
ip link set wan0 mtu 1500
in_ns provider ip link set far mtu 1500

eval "inside=\$provider_pid"
nsenter --net="/proc/$inside/ns/net" ip addr del 64:ff9b::c633:6401/128 dev lo
nsenter --net="/proc/$inside/ns/net" timeout 10 python3 -I "$work/advertise.py"
check "the router there says another prefix, and is believed" "$(until_is 3 "2001:db8:7 whole" ask tcp 100)" "2001:db8:7 whole"

before=$(six)
in_ns provider ip addr add 2001:db8:8::1/64 dev far nodad
ip addr add 2001:db8:8::2/64 dev wan0 nodad
ip addr del 2001:db8:7::2/64 dev wan0
ip -6 route replace default via 2001:db8:8::1
six8() { ip -6 route show proto 112 | grep -c '^2001:db8:8:.* dev clat0' || true; }
check "the provider renumbers, and the address with it" "$(until_is 100 1 six8)" "1"
check "  with no route to the old one left" "$(ip -6 route show "$before" | wc -l)" "0"
check "  and the host is on the internet again" "$(until_is 3 "2001:db8:8 whole" ask tcp 100)" "2001:db8:8 whole"

printf 'interface wan0 {\n\tconfig = "2001:db8:8::2/64"\n}\ninterface lan0 {\n\tconfig = "192.168.7.1/24"\n}\n' > "$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 || cat "$work/apply"
check "taken out of the configuration, it is gone" \
	"$(ip link show clat0 2>/dev/null | wc -l) $(pgrep -cf "$work/run/clat/between" || true)" "0 0"
check "  with its route" "$(ip -6 route show proto 112 | wc -l)" "0"

[ "$failures" -eq 0 ] || { cat "$work/run/clat/between.log" 2>/dev/null | tail -20; echo "$failures failed"; exit 1; }
echo "clat.sh: all passed"
