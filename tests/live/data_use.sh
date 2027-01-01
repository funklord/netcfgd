#!/bin/sh
# What an uplink carries of its month's `data_limit` (project.md 10.1190), against
# pings of a known size, over a restart of the daemon, and over the link made again.
#
#     unshare -rn sh tests/live/data_use.sh
#
# HOW IT STOPS: one daemon, killed by pid in the trap; every wait is
# a count of tenths, at most thirty seconds, the daemon looking every ten.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "data_use.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "data_use.sh: skipping: $1"
	exit 0
}

[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
command -v ip >/dev/null 2>&1 || skip "no ip(8) to make the networks with"
command -v ping >/dev/null 2>&1 || skip "no ping to carry anything with"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare -rn"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-data.XXXXXX")
daemon=
cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null && wait "$daemon" 2>/dev/null
	ip link del wan0 2>/dev/null || true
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
interface wan0 {
	config = "192.0.2.1/24"
	data_limit = "100kB"
}
CONF

links() {
	ip link add wan0 type veth peer name far0
	for end in wan0 far0; do
		echo 1 > "/proc/sys/net/ipv6/conf/$end/disable_ipv6" 2>/dev/null || true
	done
	ip address add 192.0.2.1/24 dev wan0
	ip link set wan0 up
	ip link set far0 up
	ip neighbour replace 192.0.2.2 lladdr 02:00:00:00:00:02 dev wan0 nud permanent
}
run() {
	"$build/netcfgd" --no-apply-on-start >> "$work/daemon.log" 2>&1 &
	daemon=$!
}
stop() {
	kill "$daemon"
	wait "$daemon" 2>/dev/null || true
	daemon=
}
said() { "$build/ncfg" explain interface wan0 | sed -n 's/^  data *\(.*\)   \[netcfgd\]$/\1/p'; }
# until_said PATTERN: `ncfg explain`'s line once it matches, or as it is after thirty seconds.
until_said() {
	tries=0
	until said | grep -q "$1"; do
		tries=$((tries + 1))
		[ "$tries" -gt 300 ] && break
		sleep 0.1
	done
	said | sed 's/ carried since.*\(, [0-9]*%\).*/\1/'
}
# Sent into nowhere, 1042 bytes each: nobody answers, and what is sent is counted.
pings() { ping -q -c "$1" -i 0.01 -s 1000 -W 1 192.0.2.2 > /dev/null 2>&1 || true; }

links
pings 20
check "nothing is said to be counted before anybody has" "$(said | cut -d, -f1)" "may carry 100 kB a month"
run
check "what went before the first look is no part of it" "$(until_said '^0 bytes')" "0 bytes of the 100 kB a month, 0%"
pings 50
check "what goes after is" "$(until_said '^52')" "52.1 kB of the 100 kB a month, 52%"
stop
pings 20
check "nor is it lost while the daemon is stopped" "$(until_said '^72')" "72.9 kB of the 100 kB a month, 72%"
run
pings 10
check "or by its starting again" "$(until_said '^83')" "83.3 kB of the 100 kB a month, 83%"
kept() { awk '{ print $1, ($3 >= 83000 ? "kept" : $3) }' "$work/run/state/data-use" 2>/dev/null; }
tries=0
until [ "$(kept)" = "wan0 kept" ] || [ "$tries" -gt 300 ]; do
	tries=$((tries + 1))
	sleep 0.1
done
check "passing four fifths of it, it is written at once" "$(kept)" "wan0 kept"
tries=0
until "$build/ncfg" alarms 2>/dev/null | grep -q 'netcfgd.data' || [ "$tries" -gt 300 ]; do
	tries=$((tries + 1))
	sleep 0.1
done
check "  and is an alarm" "$("$build/ncfg" alarms 2>&1 | grep -c 'wan0 has carried 80% of the 100 kB')" 1
ip link del wan0
sleep 11
links
check "a link made again goes on from there" "$(until_said '^83')" "83.3 kB of the 100 kB a month, 83%"

echo
if [ "$failures" -ne 0 ]; then
	tail -20 "$work/daemon.log"
	cat "$work/run/state/data-use" 2>/dev/null || true
	echo "data_use.sh: $failures check(s) failed"
	exit 1
fi
echo "data_use.sh: all checks passed"
