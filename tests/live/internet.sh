#!/bin/sh
# "Why is there no internet?", broken one layer at a time (project.md 10.1152).
#
# The unit test says each answer from an observation somebody wrote; this makes
# the kernel produce them. A wire to a second namespace stands in for a router:
# its far end down is a cable out, its address gone is a router that does not
# answer -- which the kernel's neighbour table has to say, since netcfgd asks no
# router anything -- and an empty resolver file is a machine with no name
# server. The check that fails is the operator's own `probe`, which only the
# daemon runs, so what it found has to reach `ncfg`.
#
# Runs under `unshare -rn`. HOW IT STOPS: every wait is counted, and the trap
# ends the daemon and the far namespace.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "internet.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "internet.sh: skipping: $1"
	exit 0
}

for tool in ip python3 nsenter unshare; do
	command -v "$tool" >/dev/null 2>&1 || skip "no $tool"
done
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-internet.XXXXXX")
daemon=
far=
cleanup() {
	for pid in $daemon $far; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	# A signalled daemon writes on its way out, so once is not enough.
	waited=0
	while [ -d "$work" ] && [ "$waited" -lt 50 ]; do
		rm -rf "$work" 2>/dev/null && break
		waited=$((waited + 1))
		sleep 0.1
	done
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"
export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
export NCFG_RESOLV_CONF="$work/resolv.conf"
echo "nameserver 192.0.2.1" > "$NCFG_RESOLV_CONF"

failures=0
step() {
	"$build/ncfg" explain internet --json 2>/dev/null | python3 -c '
import json, sys
print(json.load(sys.stdin).get("step", ""))' 2>/dev/null || true
}
# WHAT, the step it has to come to, and a piece of what a person is told.
# Waited for, up to 20 s: the daemon's answer trails the kernel's news.
answers() {
	waited=0
	while [ "$(step)" != "$2" ] && [ "$waited" -lt 100 ]; do
		waited=$((waited + 1))
		sleep 0.2
	done
	said=$("$build/ncfg" explain 2>&1 || true)
	if [ "$(step)" = "$2" ] && echo "$said" | grep -qF -- "$3"; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "       expected: $2, and \"$3\""
		echo "       actual:   $(step), and $said"
		failures=$((failures + 1))
	fi
}
# WHAT, how many lines of `ncfg status` are about it.
status_lines() {
	found=$("$build/ncfg" status 2>/dev/null | grep -c '^internet: ' || true)
	if [ "$found" = "$2" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1: $found line(s), expected $2"
		failures=$((failures + 1))
	fi
}

ip link set lo up
unshare -n sleep 300 &
far=$!
waited=0
while [ "$(readlink "/proc/$far/ns/net" 2>/dev/null)" = "$(readlink /proc/self/ns/net)" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && skip "no second network namespace"
	sleep 0.1
done
router() { nsenter -t "$far" -n "$@"; }
ip link add up0 type veth peer name far0
ip link set far0 netns "$far"

echo 0 > "$work/verdict"
cat > "$work/probe" <<'PROBE'
#!/bin/sh
read -r verdict < "$(dirname -- "$0")/verdict"
[ "$verdict" = 0 ] || echo "no reply from the place it asks" >&2
exit "$verdict"
PROBE
chmod 755 "$work/probe"
cat > "$work/etc/netcfgd.conf" <<CONF
interface up0 {
	config = "192.0.2.10/24"
	routes = "default via 192.0.2.1"
	probe {
		command    = "$work/probe"
		interval   = 1
		timeout    = 2
		down_after = 1
		up_after   = 1
	}
}
CONF

"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
while [ ! -e "$work/run/fuzznet.sock" ] && [ "$waited" -lt 100 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
[ -e "$work/run/fuzznet.sock" ] || { cat "$work/daemon.log" >&2; exit 1; }

answers "the far end off is a connection with nothing at the other end" link \
	"nothing it runs over is connected"
status_lines "  and \`ncfg status\` says so, last" 1

router ip link set far0 up
router ip addr add 192.0.2.1/24 dev far0
answers "all of it there is nothing broken, with the check's own word for it" none \
	"the check its configuration names gets through"
status_lines "  and \`ncfg status\` says nothing of it" 0

echo 1 > "$work/verdict"
answers "the operator's check failing is said in its own words" probe \
	"no reply from the place it asks"
echo 0 > "$work/verdict"
answers "  and no longer once it gets through" none "Nothing is wrong"

: > "$NCFG_RESOLV_CONF"
answers "no name server is said" resolver "has no name server"
echo "nameserver 192.0.2.1" > "$NCFG_RESOLV_CONF"

# A router that is gone: nobody answers for its address, and something sends,
# as any program would. To the discard port of an address past it.
router ip addr del 192.0.2.1/24 dev far0
ip neigh flush dev up0
python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for turn in range(200):
    try:
        s.sendto(b"x", ("198.51.100.9", 9))
    except OSError:
        pass
    time.sleep(0.2)' &
sender=$!
answers "a router that does not answer is said by its address" router \
	"The router at 192.0.2.1 does not answer"
kill "$sender" 2>/dev/null || true
wait "$sender" 2>/dev/null || true
router ip addr add 192.0.2.1/24 dev far0
ip neigh flush dev up0
answers "  and no longer once it is back" none "Nothing is wrong"

found=$(grep -c 'the way to the internet, router: The router at 192.0.2.1' "$work/daemon.log" || true)
if [ "$found" = 1 ]; then
	echo "ok   the daemon's log has it once, as it changed"
else
	echo "FAIL the daemon's log has the router $found time(s), expected 1"
	grep 'the way to the internet' "$work/daemon.log" || true
	failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
	echo "internet.sh: $failures failure(s)"
	exit 1
fi
echo "internet.sh: all passed"
