#!/bin/sh
# A device switched on from here by `ncfg wake` (project.md 10.1189): the frame
# has to be on the wire of the network the device is on, and on no other.
#
#     unshare -rn sh tests/live/wake.sh
#
# Two veth pairs stand for two networks, and a packet socket at the far end of
# each hears what a sleeping machine's card would.
#
# HOW IT STOPS: one daemon, killed by pid in the trap; the listener gives up after
# three seconds; every wait is a count of tenths, at most ten seconds.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "wake.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "wake.sh: skipping: $1"
	exit 0
}

[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
command -v ip >/dev/null 2>&1 || skip "no ip(8) to make the networks with"
command -v python3 >/dev/null 2>&1 || skip "no python3 to listen with"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare -rn"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-wake.XXXXXX")
daemon=
cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null && wait "$daemon" 2>/dev/null
	ip link del lan0 2>/dev/null || true
	ip link del lan1 2>/dev/null || true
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
		echo "     expected: $3"
		echo "     got:      $2"
		failures=$((failures + 1))
	fi
}

NCFG_CONFIG_DIR="$work/etc"
NCFG_RUN_DIR="$work/run"
export NCFG_CONFIG_DIR NCFG_RUN_DIR
mkdir -p "$work/etc" "$work/run"
cat > "$work/etc/netcfgd.conf" <<'CONF'
global { control { root = "any" } }
interface lan0 {
	config = "10.1.0.1/24"
	dhcp_server {
		host nas {
			mac = "02:00:00:00:00:10"
			address = "10.1.0.10"
		}
	}
}
interface lan1 { config = "10.2.0.1/24" }
CONF
for each in 0 1; do
	ip link add "lan$each" type veth peer name "far$each"
	ip link set "lan$each" up
	ip link set "far$each" up
done

# What comes to both far ends in the three seconds: `far0 02:...`, or nothing.
cat > "$work/listen.py" <<'PY'
import select, socket, sys, time

ends = {}
for name in ("far0", "far1"):
	one = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0842))
	one.bind((name, 0x0842))
	ends[one] = name
print("listening", flush=True)
until = time.monotonic() + 3
while time.monotonic() < until:
	for one in select.select(list(ends), [], [], 0.2)[0]:
		frame, address = one.recvfrom(2048)
		if address[2] == socket.PACKET_OUTGOING:
			continue
		body = frame[14:116]
		mac = body[6:12]
		whole = frame[:6] == b"\xff" * 6 and body == b"\xff" * 6 + mac * 16
		print(ends[one], mac.hex(":"), "whole" if whole else "damaged", flush=True)
PY

"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
tries=0
until [ -S "$work/run/fuzznet.sock" ] && "$build/ncfg" status > /dev/null 2>&1; do
	tries=$((tries + 1))
	[ "$tries" -gt 100 ] && break
	sleep 0.1
done

# heard DEVICE [IFACE]: what the far ends hear of `ncfg wake` of it.
heard() {
	python3 "$work/listen.py" > "$work/heard" &
	listener=$!
	tries=0
	until grep -q listening "$work/heard"; do
		tries=$((tries + 1))
		[ "$tries" -gt 100 ] && break
		sleep 0.1
	done
	"$build/ncfg" wake "$@" > "$work/said" 2>&1 || true
	wait "$listener"
	grep -v listening "$work/heard" | sort | tr '\n' ' ' || true
}

check "one known by its name is called where it is" "$(heard nas)" "far0 02:00:00:00:00:10 whole "
check "  and that is said" "$(grep -c '^called 02:00:00:00:00:10 to wake on lan0\.' "$work/said")" 1
check "by its address as well" "$(heard 10.1.0.10)" "far0 02:00:00:00:00:10 whole "
check "one known by its hardware address alone is called everywhere" \
	"$(heard 02:00:00:00:00:20)" "far0 02:00:00:00:00:20 whole far1 02:00:00:00:00:20 whole "
check "  or where it is said to be" "$(heard 02:00:00:00:00:20 lan1)" "far1 02:00:00:00:00:20 whole "
check "one nobody knows is refused, with what to give" "$("$build/ncfg" wake printer 2>&1 |
	grep -c 'no device here is known as `printer`')" 1
ip link set lan1 down
check "a network that is down is said to be" "$(tries=0
	while [ "$tries" -lt 50 ]; do
		tries=$((tries + 1))
		if "$build/ncfg" wake nas lan1 2>&1 | grep -q 'lan1 is not up'; then
			echo said
			break
		fi
		sleep 0.1
	done)" said

echo
if [ "$failures" -ne 0 ]; then
	tail -20 "$work/daemon.log"
	echo "wake.sh: $failures check(s) failed"
	exit 1
fi
echo "wake.sh: all checks passed"
