#!/bin/sh
# Which device uses the internet now (project.md 10.1177).
#
#     unshare -rnm sh tests/live/traffic.sh
#
# This namespace is a router that translates: two devices on its LAN, by IPv4 and one by
# IPv6 too, and a server on the internet. What each fetches and sends is of a known size,
# and `ncfg traffic --json` has to say it to within what the headers add; a connection
# between the two devices, and one from the internet to a port forwarded to a device, are
# told apart. Once more with software flow offload, where most packets pass no rule.
#
# WHAT IT LEAVES: nothing, and it deletes nothing. Its files are on a tmpfs mounted in
# its own mount namespace (the `m`), which goes with the last process in it.
#
# HOW IT STOPS: each transfer is one bounded python program, the namespace holders are
# `sleep 180`, and the EXIT trap kills them and the daemon by pid.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "traffic.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "traffic.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/traffic.sh"
for tool in ip ping python3 nsenter unshare timeout mount; do
	command -v "$tool" >/dev/null 2>&1 || skip "$tool is not installed"
done
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"
[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt 2>/dev/null || echo unknown)" ] ||
	skip "it wants a mount namespace of its own: unshare -rnm"
work=/mnt
mount -t tmpfs -o size=16m tmpfs "$work" 2>/dev/null || skip "no tmpfs could be mounted for its files"
# Of this run alone: a process is found by its configuration's path, and two runs at once
# would find each other's.
work="$work/$$"

holders=
daemon=
cleanup() {
	for pid in $daemon $holders; do
		kill "$pid" 2>/dev/null || true
	done
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run" "$work/state"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_STATE_DIR="$work/state"
ncfg="$build/ncfg"

failures=0
check() {
	if [ "$2" = "$3" ]; then
		printf 'ok   %s\n' "$1"
	else
		printf 'FAIL %s\n       expected: %s\n       actual:   %s\n' "$1" "$3" "$2"
		failures=$((failures + 1))
	fi
}

own=$(readlink /proc/$$/ns/net)
ip link set lo up
ip link add br0 type bridge
ip link set br0 up
# A machine that runs containers has br_netfilter loaded, which follows a packet at the
# bridge's port as well: with offload the kernel then counts what enters there twice. A
# router has it not, and this namespace says so for itself.
for call in iptables ip6tables; do
	[ ! -w "/proc/sys/net/bridge/bridge-nf-call-$call" ] || echo 0 > "/proc/sys/net/bridge/bridge-nf-call-$call"
done
for name in tv phone net; do
	unshare -n sleep 180 &
	pid=$!
	holders="$holders $pid"
	eval "${name}_pid=$pid"
	n=0
	while [ "$(readlink "/proc/$pid/ns/net" 2>/dev/null)" = "$own" ] && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	ip link add "${name}0" type veth peer name far
	ip link set far netns "$pid"
done
ip link set tv0 master br0 up
ip link set phone0 master br0 up
in_ns() { # $1 whose, then the command
	eval "pid=\$${1}_pid"
	shift
	nsenter --net="/proc/$pid/ns/net" "$@"
}
in_ns tv sh -c "ip link set lo up; ip link set far address 02:00:00:00:00:21; ip addr add 10.71.0.21/24 dev far
	ip addr add fd71::21/64 dev far nodad; ip link set far up
	ip route add default via 10.71.0.1; ip route add default via fd71::1"
in_ns phone sh -c "ip link set lo up; ip link set far address 02:00:00:00:00:22; ip addr add 10.71.0.22/24 dev far
	ip link set far up; ip route add default via 10.71.0.1"
in_ns net sh -c "ip link set lo up; ip addr add 198.51.100.9/24 dev far; ip addr add 2001:db8:9::9/64 dev far nodad
	ip link set far up; ip route add fd71::/64 via 2001:db8:9::1"

cat > "$work/move.py" <<'PY'
# move.py serve ADDRESS PORT | fetch ADDRESS PORT DOWN UP HOLD: a server that sends DOWN
# bytes and takes UP, and who asks it, keeping the connection for HOLD seconds after.
import socket, sys, time
def family(address):
	return socket.AF_INET6 if ":" in address else socket.AF_INET
if sys.argv[1] == "serve":
	s = socket.socket(family(sys.argv[2]))
	s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
	s.bind((sys.argv[2], int(sys.argv[3])))
	s.listen(8)
	s.settimeout(25)
	c, _ = s.accept()
	c.settimeout(25)
	down, up = (int(word) for word in c.makefile("rb", 0).readline().split())
	c.sendall(b"x" * down)
	while up > 0:
		up -= len(c.recv(65536))
	c.sendall(b"k")
	c.recv(1)
else:
	address, port, down, up, hold = sys.argv[2], *map(int, sys.argv[3:7])
	for _ in range(50):
		c = socket.socket(family(address))
		c.settimeout(20)
		try:
			c.connect((address, port))
			break
		except OSError:
			c.close()
			time.sleep(0.1)
	c.sendall(b"%d %d\n" % (down, up))
	while down > 0:
		down -= len(c.recv(65536))
	c.sendall(b"y" * up)
	c.recv(1)
	print("moved", flush=True)
	time.sleep(hold)
PY
cat > "$work/of.py" <<'PY'
# of.py KEY: that device's row, down and up in whole hundreds of thousands of bytes, so
# that acknowledgements do not show; "this" is the machine itself, "all" every row's sum.
import json, sys
rows = json.load(sys.stdin)["devices"]
def moved(some):
	return "%d down %d up" % (sum(r["down"] for r in some) // 100000, sum(r["up"] for r in some) // 100000)
if sys.argv[1] == "all":
	print(moved(rows))
else:
	some = [r for r in rows if sys.argv[1] == (r.get("mac") or r.get("address") or "this")]
	print(some[0].get("address", "-"), moved(some) if len(some) == 1 else "in %d rows" % len(some)) if some else print("no row")
PY

configure() { # $1 what `global` holds besides
	cat > "$work/etc/netcfgd.conf" <<CONF
global { $1 }
interface br0 {
	config = ["10.71.0.1/24", "fd71::1/64"]
	forwarding = true
}
interface net0 {
	config = ["198.51.100.1/24", "2001:db8:9::1/64"]
	forwarding = true
	nat = true
	port_forward "camera" {
		protocol = "tcp"
		port = 8080
		to = "10.71.0.22"
	}
}
CONF
	"$ncfg" apply > "$work/apply" 2>&1 || check "it applies" "$(cat "$work/apply")" ""
}
between() { # who serves, who asks, the address, the port, down, up, the address served on
	in_ns "$1" timeout 30 python3 "$work/move.py" serve "${7:-$3}" "$4" 2> "$work/served.$4" &
	: > "$work/moved.$4"
	in_ns "$2" timeout 30 python3 "$work/move.py" fetch "$3" "$4" "$5" "$6" 3 > "$work/moved.$4" 2>&1 &
	n=0
	until grep -q moved "$work/moved.$4" || [ "$n" -gt 100 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}
# Sooner than a second after the last, the last is what is answered.
look() { sleep 1; "$ncfg" traffic --json > "$work/said" 2> "$work/why" || cat "$work/why"; }
row() { python3 "$work/of.py" "$1" < "$work/said"; }

configure ""
"$build/netcfgd" --fuzznet-dir "" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
n=0
while [ ! -S "$work/run/netcfgd.sock" ] && [ "$n" -lt 100 ]; do
	sleep 0.1
	n=$((n + 1))
done
"$ncfg" traffic > "$work/words" 2>&1 || true
check "nobody doing anything, it says so" "$(cat "$work/words")" "no device has a connection to the internet now"

round() { # $1 what it is a round of, $2 its ports' first figures
	look
	between net tv 198.51.100.9 "${2}1" 3000000 500000
	between net tv 2001:db8:9::9 "${2}2" 1000000 0
	between tv phone 10.71.0.21 "${2}3" 5000000 0
	look
	check "$1: the TV's, by IPv4 and IPv6, are one device's" "$(row 02:00:00:00:00:21)" "10.71.0.21 40 down 5 up"
	check "  and what the two moved between them is nobody's use of the internet" "$(row all)" "40 down 5 up"
	between phone net 198.51.100.1 8080 700000 0 10.71.0.22
	look
	check "  what is fetched of the phone, through a forwarded port, is its sending" \
		"$(row 02:00:00:00:00:22)" "10.71.0.22 0 down 7 up"
	check "  and the TV has moved nothing since" "$(row all)" "0 down 7 up"
}
round "without offload" 700
"$ncfg" traffic > "$work/words" 2>&1 || true
check "in words, a table with the TV in it" "$(grep -c '10\.71\.0\.21' "$work/words")" "1"

configure 'flow_offload = "software"'
sleep 1
round "with software flow offload" 710

in_ns net timeout 30 python3 "$work/move.py" serve 198.51.100.9 7201 2> /dev/null &
look
timeout 30 python3 "$work/move.py" fetch 198.51.100.9 7201 2000000 0 3 > "$work/moved.7201" 2>&1 &
sleep 1
look
check "the router's own is a row of its own" "$(row this)" "- 20 down 0 up"

echo
if [ "$failures" -eq 0 ]; then
	echo "traffic.sh: all checks passed"
else
	echo "traffic.sh: $failures check(s) failed"
	cat "$work/said" "$work/words" "$work/why" "$work"/served.* 2>/dev/null || true
	tail -5 "$work/daemon.log"
	exit 1
fi
