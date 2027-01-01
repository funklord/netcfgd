#!/bin/sh
# A captive-portal check that hangs does not hold the daemon (10.983), and
# neither does an uplink probe that hangs (10.984).
#
#     unshare -rn sh tests/live/portal_hang.sh
#
# The portal check's URL here is behind a dummy link, which drops what it is
# sent without a word: the helper's connect waits out its deadline and the
# helper its own alarm, attempt after attempt -- a network whose nameserver or
# gateway is dead, met at the moment somebody joins it. The daemon used to wait
# for each attempt, up to seven seconds, and `ncfg status` went unanswered for
# ten seconds at a time. Now the probe is started on one tick and read on a
# later one, so the daemon answers throughout -- and still says, a tick late,
# that the network could not be checked.
#
# Beside it, an uplink probe (0119) that never answers, `sleep 30` under a
# four-second timeout every second: the daemon waited out each one, which is
# a probe doing its job on a dead uplink. Started and read later now too.
#
# HOW IT STOPS: one daemon, killed by pid in the trap; twenty rounds of one
# `ncfg status` under `timeout 3` and a second's sleep.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "portal_hang.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "portal_hang.sh: skipping: $1"
	exit 0
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare -rn"
ip link add ncfg-void type dummy 2>/dev/null || skip "this kernel makes no dummy link"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-portal-hang.XXXXXX")
daemon=
cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null
	ip link del portal0 2>/dev/null || true
	ip link del ncfg-void 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"

ip link set lo up
ip addr add 10.77.0.1/24 dev ncfg-void
ip link set ncfg-void up

# A port and a sleep this run alone uses, so that what the daemon leaves behind
# can be looked for by name in a pid namespace shared with the whole machine.
port=$((20000 + $$ % 20000))
nap="30.$$"
cat > "$work/etc/netcfgd.conf" <<CONF
device portal0 {
	wifi { portal_check = "http://10.77.0.53:$port/generate_204" }
	kind = "dummy"
}
interface portal0 {
	config = "10.3.3.1/24"
	probe {
		command  = "/bin/sleep"
		args     = ["$nap"]
		interval = 1
		timeout  = 4
	}
}
CONF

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

env NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" \
	"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!

rounds=0
slow=0
worst=0
probing=0
while [ "$rounds" -lt 20 ]; do
	rounds=$((rounds + 1))
	started=$(date +%s%N)
	NCFG_RUN_DIR="$work/run" timeout 3 "$build/ncfg" status > /dev/null 2>&1 || true
	took=$(( ($(date +%s%N) - started) / 1000000 ))
	[ "$took" -gt "$worst" ] && worst=$took
	[ "$took" -gt 2000 ] && slow=$((slow + 1))
	# The probe's own program, a child of the daemon, running meanwhile.
	ps -o comm= --ppid "$daemon" 2>/dev/null | grep -qx sleep && probing=$((probing + 1))
	sleep 1
done

check "the daemon answers within two seconds while the portal check and a probe hang" \
	"$slow slow, worst ${worst} ms" "0 slow, worst ${worst} ms"
check "  and says the network could not be checked" \
	"$(grep -c 'could not be checked' "$work/daemon.log" | sed 's/^[1-9][0-9]*$/said/')" said
check "  while the uplink probe was seen running" \
	"$([ "$probing" -gt 0 ] && echo yes || echo no)" yes
check "  leaving no helper behind but the two still pending" \
	"$(ps -o pid= --ppid "$daemon" 2>/dev/null | wc -l | awk '{ print ($1 <= 2) ? "yes" : "no, " $1 }')" yes

# And a daemon that stops ends what it had pending rather than leaving it to
# its own alarm: both live between ticks now, so nothing else would.
kill "$daemon" 2>/dev/null || true
waited=0
while kill -0 "$daemon" 2>/dev/null && [ "$waited" -lt 100 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
daemon=
sleep 0.5
check "a daemon that stops leaves no probe of either kind behind" \
	"$(pgrep -f "10\.77\.0\.53:$port|[s]leep $nap" | wc -l)" 0

echo
if [ "$failures" -eq 0 ]; then
	echo "portal_hang.sh: all checks passed"
else
	echo "portal_hang.sh: $failures check(s) failed"
	sed -n '1,40p' "$work/daemon.log"
	exit 1
fi
