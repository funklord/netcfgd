#!/bin/sh
# mDNS carried between a router's networks (project.md 10.1176).
#
#     unshare -rnm sh tests/live/mdns.sh
#
# This namespace is the router, `mdns_between = ["lan0", "iot0"]`; a phone and a
# television sit in namespaces of their own, and a third network is not named. The phone
# asks for a cast device, IPv4 and IPv6, and the television answers what it hears: both
# are looked at, so that a question which was carried and never answered shows as one.
# Then a second carrier between the same two networks, which has to end nowhere.
#
# WHAT IT LEAVES: nothing, and it deletes nothing. Its files are on a tmpfs mounted in
# its own mount namespace (the `m`), which goes with the last process in it.
#
# HOW IT STOPS: every speaker is one bounded python program; the namespace holders are
# `sleep 120`, killed by the EXIT trap with the daemon's child.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "mdns.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "mdns.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/mdns.sh"
for tool in ip python3 nsenter unshare timeout mount; do
	command -v "$tool" >/dev/null 2>&1 || skip "$tool is not installed"
done
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"
# The machine's own mounts are not this script's to add to.
[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt 2>/dev/null || echo unknown)" ] ||
	skip "it wants a mount namespace of its own: unshare -rnm"
work=/mnt
mount -t tmpfs -o size=16m tmpfs "$work" 2>/dev/null || skip "no tmpfs could be mounted for its files"
# Of this run alone: a process is found by its configuration's path, and two runs at once
# would find each other's.
work="$work/$$"

holders=
second=
cleanup() {
	for pid in $holders $second $(cat "$work/run/mdns/between.pid" 2>/dev/null || true); do
		kill "$pid" 2>/dev/null || true
	done
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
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
at=0
for name in lan iot other; do
	at=$((at + 1))
	unshare -n sleep 120 &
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
	nsenter --net="/proc/$pid/ns/net" sh -c "ip link set lo up; ip addr add 10.9$at.0.2/24 dev far
		ip addr add fe80::$at:2/64 dev far nodad; ip link set far up"
done
in_ns() { # $1 the network, then the command
	eval "pid=\$${1}_pid"
	shift
	nsenter --net="/proc/$pid/ns/net" "$@"
}

cat > "$work/speak.py" <<'PY'
# speak.py ROLE FAMILY: `tv` answers what is asked of it for 5 s, `phone` asks for 4 s,
# `hear` listens for 4 s. Each prints what it heard, one line a packet.
import socket, struct, sys, time
role, six = sys.argv[1], sys.argv[2] == "6"
index = socket.if_nametoindex("far")
group = ("ff02::fb", 5353, 0, index) if six else ("224.0.0.251", 5353)
s = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if six:
	s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
	s.bind(("::", 5353))
	s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
	             socket.inet_pton(socket.AF_INET6, "ff02::fb") + struct.pack("@I", index))
	s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
	s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
else:
	s.bind(("", 5353))
	s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
	             struct.pack("=4s4si", socket.inet_aton("224.0.0.251"), bytes(4), index))
	s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, struct.pack("=4s4si", bytes(4), bytes(4), index))
	s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
name = b"\x0b_googlecast\x04_tcp\x05local\x00"
# Asked to be answered alone (the class's top bit), which the router has to undo.
question = struct.pack(">6H", 0, 0, 1, 0, 0, 0) + name + struct.pack(">HH", 12, 0x8001)
target = b"\x02TV\xc0\x0c"
answer = (struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + name +
          struct.pack(">HHIH", 12, 1, 120, len(target)) + target)
end = time.time() + (5 if role == "tv" else 4)
asked = 0
while time.time() < end:
	if role == "phone" and time.time() > asked + 1:
		asked = time.time()
		s.sendto(question, group)
	s.settimeout(0.2)
	try:
		got, who = s.recvfrom(9000)
	except socket.timeout:
		continue
	kind = "answer" if got[2] & 0x80 else "question"
	alone = "" if kind == "answer" else " alone" if got[-2] & 0x80 else " to all"
	print(kind + alone, flush=True)
	if role == "tv" and kind == "question":
		s.sendto(answer, who if got[-2] & 0x80 else group)
PY

apply() { # $1 what `global` holds
	cat > "$work/etc/netcfgd.conf" <<CONF
global { $1 }
interface lan0 { config = "10.91.0.1/24"; forwarding = true }
interface iot0 { config = "10.92.0.1/24"; forwarding = true }
interface other0 { config = "10.93.0.1/24"; forwarding = true }
CONF
	"$ncfg" apply > "$work/apply" 2>&1 || check "it applies" "$(cat "$work/apply")" ""
}
speak() { # $1 the family: everybody at once
	in_ns iot timeout 10 python3 "$work/speak.py" tv "$1" > "$work/tv" 2>&1 &
	tv=$!
	in_ns other timeout 10 python3 "$work/speak.py" hear "$1" > "$work/other" 2>&1 &
	other=$!
	sleep 0.5
	in_ns lan timeout 10 python3 "$work/speak.py" phone "$1" > "$work/phone" 2>&1 || true
	wait "$tv" "$other" || true
}

apply ""
speak 4
check "nothing asked for, nothing is carried" "$(cat "$work/tv" "$work/phone" "$work/other")" ""

apply 'mdns_between = ["lan0", "iot0"]'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "carrying mDNS applies, and the plan has nothing more to do" "$(tail -1 "$work/plan")" "nothing to do"
sleep 1
for family in 4 6; do
	speak "$family"
	check "IPv$family: the television hears the phone's question, asked of all" \
		"$(sort -u "$work/tv")" "question to all"
	check "  and the phone hears the answer" "$(sort -u "$work/phone")" "answer"
	check "  and a network not named hears nothing" "$(cat "$work/other")" ""
	asked=$(wc -l < "$work/tv")
	check "  and each question comes once" \
		"$([ "$asked" -ge 3 ] && [ "$asked" -le 5 ] && echo once || echo "$asked")" "once"
done

# Two that carry between the same two networks: as a second router would.
mkdir -p "$work/two"
echo "lan0 iot0" > "$work/two/conf"
ln -s "$(readlink -f "$build/netcfgd")" "$work/two/netcfgd-mdns"
"$work/two/netcfgd-mdns" "$work/two/conf" "$work/two/pid" > "$work/two/log" 2>&1
n=0
until [ -s "$work/two/pid" ] || [ "$n" -gt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
second=$(cat "$work/two/pid")
speak 4
heard=$(wc -l < "$work/phone")
check "two of them do not pass it round for ever" \
	"$([ "$heard" -ge 3 ] && [ "$heard" -le 24 ] && echo bounded || echo "$heard heard")" "bounded"
kill "$second"
second=

was=$(cat "$work/run/mdns/between.pid")
apply 'mdns_between = ["lan0", "other0"]'
check "other networks named start it again" \
	"$([ "$(cat "$work/run/mdns/between.pid")" != "$was" ] && echo again || echo same)" "again"
sleep 1
speak 4
check "  between those" "$(cat "$work/tv"; sort -u "$work/other")" "question to all"
now=$(cat "$work/run/mdns/between.pid")
apply ""
check "taken out, it is stopped" "$([ -d "/proc/$now" ] && echo runs || echo gone)" "gone"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the plan has nothing to do" "$(tail -1 "$work/plan")" "nothing to do"

echo
if [ "$failures" -eq 0 ]; then
	echo "mdns.sh: all checks passed"
else
	echo "mdns.sh: $failures check(s) failed"
	cat "$work/run/mdns/between.log" 2>/dev/null || true
	exit 1
fi
