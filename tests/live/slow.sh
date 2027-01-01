#!/bin/sh
# Why is the internet slow (project.md 10.1195)?
#
#     unshare -rnm sh tests/live/slow.sh
#
# A router and its name server in a second namespace, and the line to them made bad in one
# way at a time: in order, slow, losing what it is sent, its first name server dead. `ncfg explain slow` has to name each first, by the
# daemon as anybody asks it and once with no daemon at all.
#
# WHAT IT LEAVES: nothing, and it deletes nothing. Its files are on a tmpfs mounted in
# its own mount namespace (the `m`), which goes with the last process in it.
#
# HOW IT STOPS: the router is `sleep 120`, the name server's python ends itself after 100 s,
# and the EXIT trap kills them and the daemon by pid.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "slow.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "slow.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rnm sh tests/live/slow.sh"
for tool in ip tc ping python3 nsenter unshare timeout mount; do
	command -v "$tool" >/dev/null 2>&1 || skip "$tool is not installed"
done
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"
[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt 2>/dev/null || echo unknown)" ] ||
	skip "it wants a mount namespace of its own: unshare -rnm"
work=/mnt
mount -t tmpfs -o size=16m tmpfs "$work" 2>/dev/null || skip "no tmpfs could be mounted for its files"
work="$work/$$"

router=
server=
daemon=
cleanup() {
	for pid in $daemon $server $router; do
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
unshare -n sleep 120 &
router=$!
n=0
while [ "$(readlink "/proc/$router/ns/net" 2>/dev/null)" = "$own" ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
ip link add up0 type veth peer name far
ip link set far netns "$router"
there() { nsenter --net="/proc/$router/ns/net" "$@"; }
there sh -c "ip link set lo up; ip addr add 192.0.2.1/24 dev far; ip link set far up"

# Answers any question with its own bytes and the bit that says it is an answer.
# Not through there(), whose shell is what `$!` would name then, and not the server.
nsenter --net="/proc/$router/ns/net" timeout 100 python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.0.2.1", 53))
while True:
	q, who = s.recvfrom(512)
	if len(q) >= 12:
		s.sendto(q[:2] + bytes([q[2] | 0x80]) + q[3:], who)
' &
server=$!

cat > "$work/etc/netcfgd.conf" <<'CONF'
interface up0 {
	config = "192.0.2.2/24"
	routes = "default via 192.0.2.1"
}
CONF
# The resolver's file is this namespace's own.
resolv=$(readlink -f /etc/resolv.conf || echo /etc/resolv.conf)
[ -f "$resolv" ] || skip "there is no $resolv to put a name server in"
servers() {
	: > "$work/resolv"
	for one in "$@"; do
		echo "nameserver $one" >> "$work/resolv"
	done
}
servers 192.0.2.1
mount --bind "$work/resolv" "$resolv" || skip "the resolver's file could not be made this test's own"

"$ncfg" apply > "$work/apply" 2>&1 || check "it applies" "$(cat "$work/apply")" ""
ping -c 1 -W 2 192.0.2.1 > /dev/null || check "the router answers" no yes

# The first fact's topic, and whether what follows is in it.
first() {
	timeout 20 "$ncfg" explain slow --json > "$work/said" 2> "$work/why" || cat "$work/why"
	python3 - "$work/said" "$1" <<'PY'
import json, sys
fact = json.load(open(sys.argv[1]))["facts"][0]
print(fact["topic"], "says it" if sys.argv[2] in fact["detail"] else fact["detail"])
PY
}

# The same, asked up to six times: the daemon looks at the resolver's file at its next
# pass, seconds later.
until_first() { # the topic, what it says
	m=0
	while [ "$m" -lt 6 ]; do
		m=$((m + 1))
		got=$(first "$2")
		[ "$got" != "$1 says it" ] || break
	done
	echo "$got"
}

check "with no daemon, a machine in order is told so" "$(first "Past the router nothing was measured")" \
	"nothing says it"

"$build/netcfgd" --fuzznet-dir "" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
n=0
while [ ! -S "$work/run/netcfgd.sock" ] && [ "$n" -lt 100 ]; do
	sleep 0.1
	n=$((n + 1))
done
check "the daemon says the same" "$(first "Past the router nothing was measured")" "nothing says it"
check "  having asked the router and its name server" \
	"$(grep -c 'answered 5 of 5 pings\|name server 192.0.2.1 answered in' "$work/said")" 2

tc qdisc add dev up0 root netem delay 60ms
check "a router that takes long to answer" "$(first "The router (192.0.2.1) takes 6")" "router says it"
tc qdisc replace dev up0 root netem loss 60%
# By chance: an answer that lost none or all is asked for again.
check "a line that loses what it is sent" \
	"$(until_first router "what is lost between here and there is sent again")" "router says it"
tc qdisc del dev up0 root

servers 192.0.2.77 192.0.2.1
check "a first name server that is dead" \
	"$(until_first names "The first name server, 192.0.2.77, does not answer, and 192.0.2.1 does")" "names says it"

kill "$server"
server=
servers 192.0.2.1
check "and none that answers" "$(until_first names "did not answer within two seconds")" "names says it"

if [ "$failures" -ne 0 ]; then
	echo "slow.sh: $failures check(s) failed"
	exit 1
fi
echo "slow.sh: all checks passed"
