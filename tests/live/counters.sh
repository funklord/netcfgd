#!/bin/sh
# What a link has carried, against a transfer of a known size (project.md 10.1155).
#
#     unshare -rn sh tests/live/counters.sh
#
# Ten pings of 1000 bytes across a veth pair, IPv6 off and the far address known
# beforehand, so that nothing else is on the wire: 1042 bytes each, both ways.
# `ncfg explain interface` has to say those and the daemon has to say the same, and
# the transfer has to be no change of the machine to anybody watching it.
#
# HOW IT STOPS: each wait is counted, and the three processes kept are killed by pid
# in the trap; the links go with the namespaces.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "counters.sh: FAIL: $1" >&2
		exit 1
	fi
	echo "counters.sh: skipping: $1"
	exit 0
}
[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg is not built (make -C c)"
command -v nsenter >/dev/null 2>&1 || skip "no nsenter"
command -v python3 >/dev/null 2>&1 || skip "no python3, to ask the socket"
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net 2>/dev/null)" ]; then
	skip "this makes links; run it under \`unshare -rn\`, as the Makefile does"
fi
ip link set lo up 2>/dev/null || skip "no namespace to run in (unshare -rn)"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-counters.XXXXXX")
far=
daemon=
watcher=
cleanup() {
	for pid in $watcher $daemon $far; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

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

unshare --net -- sleep 300 &
far=$!
sleep 0.5
ip link add near0 address 02:00:00:00:00:01 type veth \
	peer name far0 address 02:00:00:00:00:02 netns "$far"
there() { nsenter -t "$far" -n "$@"; }
for end in "" there; do
	name=near0
	[ -z "$end" ] || name=far0
	# In /proc/sys of its own namespace, which is the one that opens it.
	$end sh -c "echo 1 > /proc/sys/net/ipv6/conf/$name/disable_ipv6" 2>/dev/null || true
done
there ip address add 192.0.2.2/24 dev far0
there ip link set far0 up
there ip neighbour add 192.0.2.1 lladdr 02:00:00:00:00:01 dev far0 nud permanent

export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_STATE_DIR="$work/state"
mkdir -p "$work/etc" "$work/run" "$work/state"
echo 'interface near0 { config = "192.0.2.1/24" }' > "$work/etc/netcfgd.conf"
"$build/ncfg" apply > "$work/apply" 2>&1 || true
ip neighbour replace 192.0.2.2 lladdr 02:00:00:00:00:02 dev near0 nud permanent

"$build/netcfgd" --fuzznet-dir "" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
tries=0
while [ ! -S "$work/run/netcfgd.sock" ] && [ "$tries" -lt 100 ]; do
	tries=$((tries + 1))
	sleep 0.1
done

cat > "$work/ask.py" <<'ASK'
import json, socket, sys
one = socket.socket(socket.AF_UNIX)
one.settimeout(20)
one.connect(sys.argv[1])
one.sendall(json.dumps({"request": "explain", "subject": {"subject": "interface", "name": "near0"}}).encode() + b"\n")
answer = json.loads(one.makefile().readline())
for fact in answer.get("facts", [answer]):
    if fact.get("topic") == "traffic":
        print(fact["detail"])
ASK
counted() { "$build/ncfg" explain interface near0 | sed -n 's/^  traffic *\(.*\)   \[kernel\]$/\1/p'; }
asked() { python3 "$work/ask.py" "$work/run/netcfgd.sock"; }
number() { # $1 which line, $2 which number of it
	sed -n "${1}p" "$3" | tr -cs '0-9' ' ' | awk -v n="$2" '{ print $n }'
}
grown() { echo $(($(number "$1" "$2" "$work/after") - $(number "$1" "$2" "$work/before"))); }

"$build/ncfg" monitor > "$work/events" 2>&1 &
watcher=$!
sleep 2
"$build/ncfg" status --json > "$work/status.before" 2>/dev/null || true
: > "$work/events"
counted > "$work/before"
check "each way is said" "$(wc -l < "$work/before" | tr -d ' ')" "2"
ping -c 10 -i 0.2 -s 1000 -W 2 192.0.2.2 > /dev/null 2>&1 || true
counted > "$work/after"
asked > "$work/daemon.said"
"$build/ncfg" status --json > "$work/status.after" 2>/dev/null || true
sleep 1

check "ten pings of 1000 bytes were received" "$(grown 1 1) in $(grown 1 2)" "10420 in 10"
check "and ten were sent" "$(grown 2 1) in $(grown 2 2)" "10420 in 10"
check "none of them an error, or dropped" \
	"$(grown 1 3) $(grown 1 4) $(grown 2 3) $(grown 2 4)" "0 0 0 0"
check "the daemon says the same" "$(cat "$work/daemon.said")" "$(cat "$work/after")"
check "the observation has a link and no counter in it" \
	"$(grep -c near0 "$work/status.after" | sed 's/[1-9][0-9]*/some/') $(grep -cE 'x_(bytes|packets)|traffic' "$work/status.after" || true)" "some 0"
check "and is the same before and after" \
	"$(cmp "$work/status.before" "$work/status.after" 2>&1 && echo same)" "same"
check "which nobody watching was told of" "$(cat "$work/events")" ""

check "and a link that is gone is explained without" \
	"$("$build/ncfg" explain interface no-such0 | grep -c traffic || true)" "0"

if [ "$failures" -ne 0 ]; then
	tail -20 "$work/daemon.log" | sed 's/^/daemon: /'
	echo "counters.sh: $failures check(s) failed"
	exit 1
fi
echo "counters.sh: all checks passed"
