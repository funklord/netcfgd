#!/bin/sh
# netcfgd raises the loopback, which nothing else may (10.988).
#
#     unshare -rn sh tests/live/loopback.sh
#
# A fresh network namespace starts with `lo` down, as a machine does that
# boots under OpenRC or sysvinit once ifupdown's `networking` service is off:
# nothing then reads `auto lo`. With `lo` down 127.0.0.1 is routed out of the
# uplink, and a local resolver on it answers nothing. So a daemon whose
# document does not name `lo` brings it up; one whose document names it
# leaves it to the document, which is how it is kept down.
#
# HOW IT STOPS: two daemons in turn, each killed by pid in the trap or after
# at most ten looks a second apart.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "loopback.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "loopback.sh: skipping: $1"
	exit 0
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare -rn"
ip link add ncfg-void type dummy 2>/dev/null || skip "this kernel makes no dummy link"
ip link show lo | grep -q 'state DOWN' || skip "the loopback is already up: run in a fresh namespace"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-loopback.XXXXXX")
daemon=
cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null
	ip link del ncfg-void 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"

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

lo_state() {
	ip -o link show lo | sed -n 's/.*state \([A-Z]*\).*/\1/p'
}

# One daemon on the document in $work/etc; up to ten looks for `lo` to be up,
# then stopped. Prints the loopback's state as it was left.
run_daemon() {
	env NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" \
		"$build/netcfgd" > "$work/daemon.log" 2>&1 &
	daemon=$!
	looks=0
	while [ "$looks" -lt 10 ] && [ "$(lo_state)" != UNKNOWN ]; do
		looks=$((looks + 1))
		sleep 1
	done
	# A second more where it stayed down, so an apply under way is not cut off.
	[ "$(lo_state)" = UNKNOWN ] || sleep 1
	kill "$daemon" 2>/dev/null || true
	wait "$daemon" 2>/dev/null || true
	daemon=
}

cat > "$work/etc/netcfgd.conf" <<'CONF'
interface ncfg-void { config = "10.77.0.1/24" }
CONF
run_daemon
check "a document that does not name lo has it brought up" "$(lo_state)" UNKNOWN
check "  with 127.0.0.1 on it" \
	"$(ip -o -4 addr show dev lo | awk '{ print $4 }')" 127.0.0.1/8
check "  so 127.0.0.1 is reached on the loopback" \
	"$(ip route get 127.0.0.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')" lo

ip link set lo down
cat > "$work/etc/netcfgd.conf" <<'CONF'
interface ncfg-void { config = "10.77.0.1/24" }
interface lo { enabled = false }
CONF
run_daemon
check "a document that names lo decides, and keeps it down" "$(lo_state)" DOWN

echo
if [ "$failures" -eq 0 ]; then
	echo "loopback.sh: all checks passed"
else
	echo "loopback.sh: $failures check(s) failed"
	sed -n '1,40p' "$work/daemon.log"
	exit 1
fi
