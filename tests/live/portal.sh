#!/bin/sh
# The captive portal check, against a real HTTP server on a real socket.
#
# A portal gives a machine an address, a gateway and a resolver, then answers
# every request with its own login page: everything looks configured and
# nothing works. netcfgd fetches the URL the *operator* named -- it has none of
# its own, which is 0061's decision and 0095's -- and runs the interface's
# `on portal { }` hook when something other than the expected answer arrives.
#
# The server here is a few lines of python rather than a fake protocol: HTTP is
# what netcfgd speaks to it, so the only thing worth faking is the network
# being hostile, which is done by answering a redirect instead of a 204.
#
# Needs a running netcfgd: a probe is not a plan action -- it is a question, and
# an action that ran on every apply would mean no plan ever converged -- so no
# `ncfg apply` can exercise it.
#
# Runs under `unshare -rn`: it makes a dummy interface and serves on loopback.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
export build

# **The C port's reconcile loop runs by default now** (0265), so this probe
# finds nothing and `daemon_flags` stays empty. It is kept rather than deleted
# because it is asked of the binary rather than inferred from the path: a build
# from before that decision still needs the flag, and one that never had it --
# the Rust daemon, which would refuse the option -- is left exactly as it was.
# The probe is dead weight the day nobody builds such a daemon any more.
daemon_flags=
if "$build/netcfgd" --help 2>&1 | grep -q -- '--try-the-c-daemon'; then
	daemon_flags=--try-the-c-daemon
fi
export daemon_flags

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "portal.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "portal.sh: skipping: $1"
	exit 0
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
command -v python3 >/dev/null 2>&1 || skip "no python3"
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-portal.XXXXXX")
daemon=
server=
shim_pid=
bus=
cleanup() {
	for pid in $daemon $server $shim_pid $bus; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	# Retry: a signalled daemon writes on its way out, so a single `rm -rf`
	# races the process the lines above have just asked to stop. A trap that
	# exits non-zero fails the whole run after every check has passed, which is
	# how this surfaced -- three times, in three different scripts.
	waited=0
	while [ -d "$work" ]; do
		rm -rf "$work" 2>/dev/null && break
		waited=$((waited + 1))
		[ "$waited" -gt 50 ] && break
		sleep 0.1
	done
	if [ -d "$work" ]; then
		echo "note: $work outlived five seconds of trying to remove it" >&2
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
# A name server, whatever this machine has: without one that is what a person
# is told first, and here it is the sign-in (10.1151).
export NCFG_RESOLV_CONF="$work/resolv.conf"
echo "nameserver 127.0.0.1" > "$NCFG_RESOLV_CONF"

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

log=$work/transcript
: > "$log"
ip link set lo up

# Answers 204 or a redirect, whichever the file says. A real portal answers the
# second: it intercepts the request and points at its login page.
cat > "$work/server.py" <<'PY'
import http.server, sys, os
mode_file = sys.argv[2]
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        mode = open(mode_file).read().strip()
        if mode == "clear":
            self.send_response(204)
            self.end_headers()
        else:
            self.send_response(302)
            self.send_header("Location", "http://login.example/portal")
            self.end_headers()
    def log_message(self, *args):
        print(" ".join(str(a) for a in args), flush=True)
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY

echo clear > "$work/mode"
python3 "$work/server.py" 8731 "$work/mode" > "$work/server.log" 2>&1 &
server=$!
waited=0
while ! python3 -c "
import socket,sys
s=socket.socket(); s.settimeout(0.2)
sys.exit(0 if s.connect_ex(('127.0.0.1',8731))==0 else 1)" 2>/dev/null; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && skip "the test server never started"
	sleep 0.1
done

# The device names the URL; the interface carries the hook. `portal0` is a
# dummy that gets an address, which is the transition the probe fires on.
cat > "$work/etc/netcfgd.conf" <<CONF
device portal0 {
	wifi { portal_check = "http://127.0.0.1:8731/generate_204" }
	kind = "dummy"
}
interface portal0 {
	config = "10.3.3.1/24"
	routes = "default via 10.3.3.254"
	# **Escaped, because this heredoc is unquoted.** It has to be, for \$log
	# below -- and that means a backtick in a comment is command substitution:
	# the shell ran \`report\` and \`reconcile\` as commands, printed "not
	# found" for each, and replaced them with their empty output, so the
	# comment netcfgd stored had the two words silently removed.
	#
	# \`report\`, so taking the address away below stays taken away long enough
	# for the daemon to observe the interface bare. Under \`reconcile\` it puts
	# the address back within the same pass, so the machine never looks
	# unaddressed and the transition the probe fires on never happens -- which
	# is true of the real thing too and is worth knowing.
	on_drift = "report"
	on portal {
	echo "portal iface=\$NCFG_IFACE url=\$NCFG_URL reason=\$NCFG_REASON" >> $log
	}
}
CONF

"$build/netcfgd" $daemon_flags > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
while [ ! -e "$work/run/fuzznet.sock" ] && [ "$waited" -lt 50 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
[ -e "$work/run/fuzznet.sock" ] || { cat "$work/daemon.log" >&2; exit 1; }

waited=0
while ! ip -br addr show portal0 2>/dev/null | grep -q 10.3.3.1; do
	waited=$((waited + 1))
	[ "$waited" -gt 60 ] && break
	sleep 0.1
done
sleep 2

runs() {
	grep -c '^portal ' "$log" 2>/dev/null || true
}

check "the interface was addressed" \
	"$(ip -br addr show portal0 2>/dev/null | grep -c 10.3.3.1 || true)" 1
check "and the server was asked" \
	"$([ -s "$work/server.log" ] && echo yes || echo no)" "yes"
# A clear network runs nothing. A hook that fired on every successful join is a
# hook nobody keeps.
check "a network that answers what was asked runs no hook" "$(runs)" 0

# Now make the network hostile and take the interface down and up again, which
# is the transition the probe fires on.
echo portal > "$work/mode"
ip addr del 10.3.3.1/24 dev portal0
sleep 2
"$build/ncfg" apply > /dev/null 2>&1 || true
waited=0
while [ "$(runs)" = "0" ] && [ "$waited" -lt 60 ]; do
	waited=$((waited + 1))
	sleep 0.1
done

check "a network that answers with something else runs the hook" "$(runs)" 1
check "and the script is told which interface" \
	"$(grep -c 'iface=portal0' "$log" || true)" 1
check "and which url was fetched" \
	"$(grep -c 'url=http://127.0.0.1:8731/generate_204' "$log" || true)" 1
check "and what the network said instead" \
	"$(grep -c 'got 302' "$log" || true)" 1

# **A portal stands until somebody signs in** (project.md 10.1029): the
# connectivity verdict says so, with the URL to open, it is asked again
# without running the hook again, and once the server lets requests through
# it says so and the verdict carries no portal.
portal_said() {
	"$build/ncfg" status --json 2>/dev/null | python3 -c '
import json, sys
c = json.load(sys.stdin).get("connectivity") or {}
print((c.get("portal") or {}).get("url", ""))' 2>/dev/null || true
}
check "the connectivity verdict names the portal by the url to open" \
	"$(portal_said)" "http://127.0.0.1:8731/generate_204"

# And a person at a terminal, who has no tray to be told by (10.1151): what the
# network wants and the page to open, in `ncfg status` and on asking.
check "\`ncfg status\` says the network wants a sign-in" \
	"$("$build/ncfg" status 2>/dev/null |
		grep -c '^internet: portal0 wants you to sign in before anything gets through' || true)" 1
check "  and \`ncfg explain internet\` the page to open" \
	"$("$build/ncfg" explain internet 2>/dev/null |
		grep -c 'Open http://127.0.0.1:8731/generate_204 in a browser' || true)" 1

# And NetworkManager's clients are told the same, as NM's own `PORTAL` (2),
# which a desktop's applet turns into its sign-in prompt: the shim on a
# private bus, read with gdbus. Skipped, saying so, where there is no bus.
shim="${NCFG_NM_SHIM:-$repo/adapter/netcfgd-nm/c/netcfgd-nm}"
nm_connectivity() {
	DBUS_SESSION_BUS_ADDRESS="$address" timeout 5 gdbus call --session \
		--dest org.freedesktop.NetworkManager --object-path /org/freedesktop/NetworkManager \
		--method org.freedesktop.DBus.Properties.Get org.freedesktop.NetworkManager \
		Connectivity 2>/dev/null | sed -n 's/.*uint32 \([0-9]*\).*/\1/p'
}
address=
if [ -x "$shim" ] && command -v dbus-daemon >/dev/null 2>&1 && command -v gdbus >/dev/null 2>&1; then
	eval "$(dbus-daemon --session --print-address=1 --print-pid=1 --fork | {
		read -r a
		read -r p
		echo "address='$a'; bus=$p"
	})"
	DBUS_SESSION_BUS_ADDRESS="$address" "$shim" --session > "$work/nm.log" 2>&1 &
	shim_pid=$!
	# The library reads the status over fuzznet, which can trail the socket's
	# by a pass or two: a bounded wait, 15 s.
	waited=0
	while [ "$(nm_connectivity)" != 2 ] && [ "$waited" -lt 150 ]; do
		waited=$((waited + 1))
		sleep 0.1
	done
	check "NetworkManager's clients are told it is a portal" "$(nm_connectivity)" 2
else
	echo "portal.sh: no shim or no bus here, so NM's view is not checked"
fi
sleep 6
check "and it is asked again without its hook again" "$(runs)" 1
echo clear > "$work/mode"
waited=0
while ! grep -q 'lets traffic through now' "$work/daemon.log" && [ "$waited" -lt 150 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
check "signing in -- the check clear -- is said" \
	"$(grep -c 'portal0: the captive portal lets traffic through now' "$work/daemon.log" || true)" 1
check "  and the verdict carries no portal" "$(portal_said)" ""
check "  nor does \`ncfg status\` ask for a sign-in" \
	"$("$build/ncfg" status 2>/dev/null | grep -c 'wants you to sign in' || true)" 0
if [ -n "$address" ]; then
	waited=0
	while [ "$(nm_connectivity)" = 2 ] && [ "$waited" -lt 150 ]; do
		waited=$((waited + 1))
		sleep 0.1
	done
	check "  and NM's clients are no longer told portal" \
		"$( [ "$(nm_connectivity)" != 2 ] && echo moved )" moved
fi
# And the server back to a portal, which the checks below expect of it.
grep -q 'login.example' "$work/server.py" && echo portal > "$work/mode"

# A network where nothing answers is not a portal. A portal is a thing that
# *replies*; calling a dead network one sends the operator to a login page that
# is not there, which is worse than saying nothing.
kill "$server" 2>/dev/null || true
wait "$server" 2>/dev/null || true
server=
before=$(runs)
said_before=$(grep -c 'could not be checked' "$work/daemon.log" || true)
ip addr del 10.3.3.1/24 dev portal0
sleep 2
"$build/ncfg" apply > /dev/null 2>&1 || true
sleep 3
check "a network where nothing answers does not run the portal hook" "$(runs)" "$before"
# And it said so rather than going quiet, so an operator reading the log knows
# the check happened and could not be completed.
#
# **A delta, like the hook count two lines above, and it was a whole-log count
# asserting exactly 1.** The message is one per failed probe by design -- the
# section below is about the probe firing again on the next transition -- so
# "exactly one in the whole log" asserts that only one probe ever failed, which
# is a claim about how many times the reconcile loop ran rather than about what
# netcfgd said. It held until the machine was busy: this failed inside a full
# `make live` with `actual: 2`, and passed three times out of three run on its
# own, which is 10.472's shape in this suite and the reason 10.477 gives --
# what fits inside a `sleep 3` is not fixed when the loop may tick at 5s.
#
# The intent is that it said so rather than going quiet, which is growth and
# not a total. **Waited for, up to fifteen seconds**: the daemon starts the probe
# on one tick and reads its answer on a later one (10.983), so the line comes a
# tick after the probe rather than inside it.
waited=0
said_now=$(grep -c 'could not be checked' "$work/daemon.log" || true)
while [ "$said_now" -le "$said_before" ] && [ "$waited" -lt 150 ]; do
	waited=$((waited + 1))
	sleep 0.1
	said_now=$(grep -c 'could not be checked' "$work/daemon.log" || true)
done
check "and says it could not be checked" \
	"$([ "$said_now" -gt "$said_before" ] && echo said || echo silent)" "said"

# **And a network that could not be checked is checked again.**
#
# The probe fires on a transition -- the interface has a routable address now
# and did not before -- which is right, because a question asked on every
# netlink event is a request to somebody else's server every time a cable
# moves. What it must not do is *consume* the transition on an answer that was
# not an answer: `Unreachable` means "could not be checked", and recording it
# the same way as "checked, clear" means the one network that is behind a
# portal and slow to come up is the one netcfgd never tells anybody about.
#
# The realistic case is a wifi join. The address arrives from the lease, the
# probe runs, and the resolver netcfgd is about to write has not been written
# yet -- so the name does not resolve, the verdict is `Unreachable`, and on a
# portal the operator is never told. DNS is exactly what a portal hijacks.
#
# So: bring the network back without touching the address, and the portal must
# still be found.
before=$(runs)
python3 "$work/server.py" 8731 "$work/mode" > "$work/server2.log" 2>&1 &
server=$!
waited=0
while ! python3 -c "
import socket,sys
s=socket.socket(); s.settimeout(0.2)
sys.exit(0 if s.connect_ex(('127.0.0.1',8731))==0 else 1)" 2>/dev/null; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
# No `ip addr del` and no apply: the address never stops being there, so the
# only thing that has changed is that the network works now.
waited=0
while [ "$(runs)" = "$before" ] && [ "$waited" -lt 150 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
check "a network that could not be checked is checked again once it works" \
	"$(runs)" "$((before + 1))"

# **And it gives up, which is the half a retry makes necessary.**
#
# The loop has a five-second backstop, so a check that retried forever would be
# a request to somebody else's server every five seconds for as long as the
# machine sat on a network with no route. Asserted by counting, because "it
# stopped" is not something a single observation can say: wait for the sentence
# that says it gave up, then let several more ticks pass and require the count
# not to move.
kill "$server" 2>/dev/null || true
wait "$server" 2>/dev/null || true
server=
ip addr del 10.3.3.1/24 dev portal0
sleep 2
"$build/ncfg" apply > /dev/null 2>&1 || true

gave_up() { grep -c 'giving up' "$work/daemon.log" 2>/dev/null || true; }
attempts() { grep -c 'attempt [0-9]* of' "$work/daemon.log" 2>/dev/null || true; }

waited=0
while [ "$(gave_up)" = "0" ] && [ "$waited" -lt 600 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
check "an unreachable network is eventually given up on" "$(gave_up)" 1

# Five tries and then the sentence, which is the bound this is about: the
# sixth attempt is the one that gives up rather than a seventh happening.
settled=$(attempts)
sleep 12
check "and the retries stop rather than running for ever" "$(attempts)" "$settled"

if [ "$failures" -eq 0 ]; then
	echo "portal.sh: all checks passed"
else
	echo "portal.sh: $failures check(s) failed"
	exit 1
fi
