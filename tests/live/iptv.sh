#!/bin/sh
# A provider's television, as multicast, through this router to a box (project.md 10.1178).
#
#     unshare -rnm sh tests/live/iptv.sh
#
# This namespace is the router. The provider sends channels only while its own side of the
# link has heard a join, as a provider's network does, from an address the router has a
# route to by another link only; two boxes are on one LAN, and a third on another that has none of it. The boxes
# speak IGMP by their own kernels, version 3 first and then version 2, one of them naming the
# source it wants.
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
		echo "iptv.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "iptv.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/iptv.sh"
for tool in ip python3 nsenter unshare timeout mount; do
	command -v "$tool" >/dev/null 2>&1 || skip "$tool is not installed"
done
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"
[ -e /proc/net/ip_mr_vif ] || skip "this kernel routes no multicast (CONFIG_IP_MROUTE)"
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
holders=
cleanup() {
	for pid in $holders $(cat "$work/run/iptv/between.pid" 2>/dev/null); do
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

own=$(readlink /proc/$$/ns/net)
ip link set lo up
ip link add lan0 type bridge
ip link set lan0 up
for name in tv box guest provider; do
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
	eval "pid=\$${1}_pid"
	shift
	nsenter --net="/proc/$pid/ns/net" "$@"
}
join_up() { # $1 this side, $2 whose, $3 the other's address
	eval "pid=\$${2}_pid"
	ip link add "$1" type veth peer name far
	ip link set far netns "$pid"
	in_ns "$2" sh -c "ip link set lo up; ip addr add $3 dev far; ip link set far up"
}
join_up tv0 tv 10.61.0.21/24
join_up box0 box 10.61.0.22/24
join_up guest0 guest 10.62.0.21/24
join_up wan0 provider 10.63.0.1/24
in_ns tv ip route add default via 10.61.0.1
in_ns box ip route add default via 10.61.0.1
in_ns guest ip route add default via 10.62.0.1
ip link set tv0 master lan0 up
ip link set box0 master lan0 up
# The internet is another link, as where television has a VLAN of its own.
ip link add web0 type dummy
ip addr add 10.64.0.2/24 dev web0
ip link set web0 up
ip route add default via 10.64.0.1
in_ns provider ip addr add 192.0.2.77/32 dev lo
in_ns provider ip route add 224.0.0.0/4 dev far
echo 1 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 1 > /proc/sys/net/ipv4/conf/wan0/rp_filter

cat > "$work/provider.py" <<'PY'
# A provider's network: hears joins and leaves on its link, and sends each channel while it
# is joined, fifty packets a second. What it hears goes to standard output.
import select, socket, struct, sys, time
raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IGMP)
raw.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton("224.0.0.22"), socket.inet_aton("10.63.0.1")))
raw.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton("224.0.0.2"), socket.inet_aton("10.63.0.1")))
out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
out.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 8)
# By name, or the kernel sends it by the link that has the address, which is lo.
out.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, struct.pack("4s4si", b"\0" * 4, b"\0" * 4, socket.if_nametoindex("far")))
out.bind(("192.0.2.77", 0))
channels = {}
def say(*words):
	print(*words, flush=True)
until, sent = time.time() + 170, 0
while time.time() < until:
	ready, _, _ = select.select([raw], [], [], 0.02)
	if ready:
		packet = raw.recv(2048)
		igmp = packet[(packet[0] & 15) * 4:]
		if igmp[0] == 0x22:
			at = 8
			for _ in range(struct.unpack("!H", igmp[6:8])[0]):
				kind, aux, count = igmp[at], igmp[at + 1], struct.unpack("!H", igmp[at + 2:at + 4])[0]
				group = socket.inet_ntoa(igmp[at + 4:at + 8])
				sources = [socket.inet_ntoa(igmp[at + 8 + 4 * n:at + 12 + 4 * n]) for n in range(count)]
				at += 8 + 4 * (count + aux)
				on = kind in (2, 4) or (kind in (1, 3, 5) and "192.0.2.77" in sources)
				say("on" if on else "off", group, *sources)
				if on:
					channels[group] = True
				elif kind != 5:
					channels.pop(group, None)
	for group in list(channels) + ["239.1.1.99"]:
		out.sendto(group.encode(), (group, 5000))
PY
cat > "$work/watch.py" <<'PY'
# watch.py GROUP SECONDS [SOURCE]: a box. Says how many packets came, by tens, and how many
# in its last second, and leaves.
import socket, struct, sys, time
group, seconds = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((group, 5000))
index = socket.if_nametoindex("far")
if len(sys.argv) > 3:
	def one(address):
		return struct.pack("=HH4s", socket.AF_INET, 0, socket.inet_aton(address)).ljust(128, b"\0")
	s.setsockopt(socket.IPPROTO_IP, 46, struct.pack("@I4x", index) + one(group) + one(sys.argv[3]))
else:
	s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4si", socket.inet_aton(group), b"\0" * 4, index))
came, s_end = 0, time.time() + seconds
while time.time() < s_end:
	s.settimeout(max(0.01, s_end - time.time()))
	try:
		s.recv(100)
		came += 1
	except socket.timeout:
		pass
print("watched" if came > 20 else "nothing", flush=True)
PY

configure() { # $1 what `global` holds, $2 a firewall
	cat > "$work/etc/netcfgd.conf" <<CONF
global { $1 }
interface lan0 {
	config = "10.61.0.1/24"
	forwarding = true
}
interface guest0 {
	config = "10.62.0.1/24"
	forwarding = true
}
interface wan0 {
	config = "10.63.0.2/24"
	forwarding = true
	nat = true
}
$2
CONF
	"$ncfg" apply > "$work/apply" 2>&1 || check "it applies" "$(cat "$work/apply")" ""
}
router() { "$ncfg" plan 2>&1 | grep -c 'backend' || true; }
heard() { grep -c "$1" "$work/provider" || true; }
settles() { # until the provider's log ends with that, or five seconds
	n=0
	until tail -1 "$work/provider" | grep -q "$1" || [ "$n" -gt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	tail -1 "$work/provider" | cut -d' ' -f1-2
}

television='iptv {
	uplink = "wan0"
	lan = "lan0"
}'
configure "$television" ""
check "started, the plan has nothing to do" "$(router)" "0"
carrier=$(cat "$work/run/iptv/between.pid")
check "it holds no capability" "$(sed -n 's/^CapEff:[[:space:]]*//p' "/proc/$carrier/status")" "0000000000000000"
check "a stream whose sender the router would answer by another link is let in" "$(cat /proc/sys/net/ipv4/conf/wan0/rp_filter)" "2"
in_ns provider timeout 175 python3 "$work/provider.py" > "$work/provider" 2>&1 &
holders="$holders $!"
sleep 0.5

in_ns tv timeout 20 python3 "$work/watch.py" 239.1.1.5 4 > "$work/tv" &
one=$!
in_ns guest timeout 20 python3 "$work/watch.py" 239.1.1.5 4 > "$work/guest" &
two=$!
sleep 2
# Wherever in it: the kernel reports memberships of its own, 224.0.0.22, and one may come last.
n=0
until grep -q '^on 239.1.1.5' "$work/provider" || [ "$n" -gt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
check "a channel is asked of the provider" "$(grep -m1 '^on 239.1.1.5' "$work/provider")" "on 239.1.1.5"
check "  its route leads to that network and no other" \
	"$(awk '$1 == "050101EF" { print $3, NF }' /proc/net/ip_mr_cache)" "0 7"
wait "$one" "$two" || true
check "  and it is seen" "$(cat "$work/tv")" "watched"
check "  but not on a network that is not named" "$(cat "$work/guest")" "nothing"
check "left, the provider is told at once" "$(settles '^off 239.1.1.5')" "off 239.1.1.5"

in_ns tv timeout 20 python3 "$work/watch.py" 232.1.1.6 3 192.0.2.77 > "$work/tv" || true
check "one that names its source is seen" "$(cat "$work/tv")" "watched"
check "  and the source is named to the provider" "$(grep -c '^on 232.1.1.6 192.0.2.77' "$work/provider" | sed 's/[1-9][0-9]*/yes/')" "yes"

in_ns tv timeout 20 python3 "$work/watch.py" 239.1.1.7 2 > "$work/tv" &
one=$!
in_ns box timeout 20 python3 "$work/watch.py" 239.1.1.7 5 > "$work/box" || true
wait "$one" || true
check "two watch the same, and one leaves" "$(cat "$work/tv" "$work/box" | tr '\n' ' ')" "watched watched "
check "  the provider hears of the last alone" "$(settles '^off 239.1.1.7'; grep -c '^off 239.1.1.7' "$work/provider" | sed 's/[12]/once/')" "off 239.1.1.7
once"

for name in tv box; do
	in_ns $name sh -c 'echo 2 > /proc/sys/net/ipv4/conf/far/force_igmp_version'
done
in_ns tv timeout 20 python3 "$work/watch.py" 239.1.1.8 3 > "$work/tv" || true
check "a box that speaks version 2 sees it as well" "$(cat "$work/tv")" "watched"
check "  and its leaving is told on" "$(settles '^off 239.1.1.8')" "off 239.1.1.8"
in_ns tv timeout 20 python3 "$work/watch.py" 239.255.255.250 1 > "$work/tv" || true
check "what a home announces by UPnP is not asked of the provider" "$(heard '239.255.255')" "0"
check "no route is left to a network for a channel nobody watches" \
	"$(awk 'NR > 1 && NF > 6' /proc/net/ip_mr_cache)" ""

# Behind a firewall that drops, with the rules the plan asks for, and without them.
walls='accept "established" { state = ["established", "related"] }'
configure "$television" "firewall {
	input { policy = \"drop\"; $walls }
	forward { policy = \"drop\"; $walls }
	output { policy = \"accept\" }
}"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a firewall that drops is said to end it, in three rules" \
	"$(grep -oE 'accept "(igmp-[a-z0-9]*|iptv)" \{[^}]*\}' "$work/plan" | sort -u | wc -l)" "3"
in_ns box timeout 20 python3 "$work/watch.py" 239.1.1.10 2 > "$work/box" || true
check "  and it does" "$(cat "$work/box")" "nothing"
grep -oE 'accept "(igmp-[a-z0-9]*|iptv)" \{[^}]*\}' "$work/plan" | sort -u > "$work/rules"
configure "$television" "firewall {
	input { policy = \"drop\"; $walls
$(grep igmp- "$work/rules")
	}
	forward { policy = \"drop\"; $walls
$(grep '"iptv"' "$work/rules")
	}
	output { policy = \"accept\" }
}"
in_ns box timeout 20 python3 "$work/watch.py" 239.1.1.10 3 > "$work/box" || true
check "  written as it says, a channel is seen" "$(cat "$work/box")" "watched"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the plan has nothing more to say" "$(tail -1 "$work/plan")" "nothing to do"
configure "$television" ""

ip link del tv0
ip link del lan0
ip link add lan0 type bridge
ip addr add 10.61.0.1/24 dev lan0
ip link set lan0 up
ip link set box0 master lan0 up
sleep 6
in_ns box timeout 20 python3 "$work/watch.py" 239.1.1.9 4 > "$work/box" || true
check "a network that went and came is carried to again" "$(cat "$work/box")" "watched"

configure "" ""
check "taken out, it is stopped" "$(kill -0 "$carrier" 2>/dev/null && echo runs || echo gone)" "gone"
check "  and the kernel's router is given back" "$(wc -l < /proc/net/ip_mr_vif)" "1"

echo
if [ "$failures" -eq 0 ]; then
	echo "iptv.sh: all checks passed"
else
	echo "iptv.sh: $failures check(s) failed"
	tail -20 "$work/provider"
	cat "$work/run/iptv/between.log" 2>/dev/null || true
	cat /proc/net/ip_mr_cache
	exit 1
fi
