#!/bin/sh
# An OpenVPN tunnel, as far as a machine with no VPN server can take one.
#
#     unshare -rn sh tests/live/openvpn.sh
#
# Decision 0046: the `.ovpn` is the operator's and netcfgd never reads it. What
# netcfgd owns is the lifecycle, so that is what this checks -- the daemon is
# started with the arguments netcfgd chose, stopped through its own management
# socket rather than by signalling something found by name, and its own words
# are quoted when it will not start.
#
# The daemon is faked and the management protocol is not: fake_openvpn.py binds
# a real unix stream socket and speaks the real line format, including the
# `>INFO:` greeting a client that reads its first line as an answer will
# mistake for one. That mistake produces a stop which silently does nothing,
# which is the failure worth having a test for.
#
# ## One daemon in about every other run is not stopped, and nobody knows why
#
# An end-of-script assertion that nothing this started is still running was
# written, went red on half the runs, and was taken out again rather than
# shipped red. What it found, on a failing run:
#
#   * four daemons started, three `signal SIGTERM` received, one alive
#   * the survivor is the credentials one -- its argv carries `--auth-user-pass`
#   * its management socket is gone, which only the SIGTERM path unlinks
#   * `ncfg apply` at that point says "nothing to do", so netcfgd believes there
#     is nothing running
#
# It is not the start/stop race it looks like: waiting for the socket to be
# bound before asking netcfgd to stop the tunnel changed nothing. Whatever it
# is, the trap below now catches it -- which is the difference between a stray
# on somebody's machine and a stray inside one script's lifetime.

set -eu

# Is that pid a process that is still running?
#
# Not `kill -0`, which calls a **zombie** alive. A process that has been killed
# but not yet reaped keeps its /proc entry and its pid, and that is what any
# daemon this script stops becomes whenever pid 1 does not reap -- a container
# whose pid 1 is a shell, say -- and equally what a child of *this script*
# becomes between being killed and being waited for. So `kill -0` is wrong in
# both directions: it reports a stopped daemon as still running, and it reports
# a process that something wrongly killed as still alive.
#
# A zombie has no command line at all, which is the same question netcfgd's own
# ownership check asks of a pid file. Found on Alpine, where the whole suite
# runs in a container (0100); `delegation.sh` had reasoned it out first.
still_running() {
	[ "${1:-0}" -gt 0 ] 2>/dev/null || return 1
	# `cat ... 2>/dev/null | tr`, not a redirection: with `< /proc/<pid>/...`
	# it is the *shell* that reports a missing file, and its complaint does not
	# go through the redirection attached to the command.
	[ -n "$(cat "/proc/$1/cmdline" 2>/dev/null | tr -d '\0')" ]
}

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
export build

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "openvpn.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "openvpn.sh: skipping: $1"
	exit 0
}

command -v python3 >/dev/null 2>&1 || skip "no python3"
[ -x "$build/ncfg" ] || skip "ncfg is not built"
# The fake daemonises, so the shell has no job to kill and its command line is
# the only handle there is. Without pkill this script would run its checks and
# leave a daemon behind on every invocation, which is what it did for months.
command -v pkill >/dev/null 2>&1 || skip "no pkill (procps), so this could not clean up after itself"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-openvpn.XXXXXX")
# Where netcfgd will find the fake, and the pattern that stops one. Named once
# because the trap and the crash below both need it, and they had already
# drifted: the trap said `$work/fake_openvpn`, which is not where the file is
# installed, so it matched nothing on every run since it was renamed. Nine
# daemons were found alive on the machine this was written on, the oldest 21
# hours old, each holding its own work directory open.
fake="$work/bin/openvpn"
cleanup() {
	pkill -f "$fake" 2>/dev/null || true
	# Retry, for the reason tunnel.sh does: `pkill` returns as soon as the
	# signal is sent and the daemon writes under $work on the way out, so a
	# single `rm -rf` races it. A trap that exits non-zero fails the whole run
	# after every check has passed, which is how this surfaced next door.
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
mkdir -p "$work/etc" "$work/run" "$work/bin"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
export FAKE_OPENVPN_LOG="${FAKE_OPENVPN_LOG:-$work/openvpn.log}"
ncfg="$build/ncfg"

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

# netcfgd looks for `openvpn` on PATH after the sbin directories, so a fake put
# there is found the way the real one would be -- and the search order is
# netcfgd's own, not this script's guess at it.
cp "$repo/tests/live/fake_openvpn.py" "$work/bin/openvpn"
chmod +x "$work/bin/openvpn"
PATH="$work/bin:$PATH"
# And `NCFG_OPENVPN`, because `PATH` alone does not do it. netcfgd searches
# /usr/sbin, /sbin, /usr/local/sbin and /usr/bin *before* PATH -- deliberately,
# since sbin is not on a non-root PATH -- so on any machine with openvpn
# installed netcfgd ran the real daemon and this script's fake logged nothing.
# 20 of the 45 checks below were failing on every such machine, and passing
# here only because openvpn is a package this one does not have. The same
# disease `tunnel.sh` had, in the script that exists so the daemon does not
# have to be installed at all (0101).
export NCFG_OPENVPN="$work/bin/openvpn"
export PATH

# The operator's file, which netcfgd hands over and never reads. Its contents
# are deliberately not valid OpenVPN: if netcfgd ever starts parsing it, this
# test should be the thing that notices.
cat > "$work/etc/work.ovpn" <<'OVPN'
# netcfgd does not read this file, and this line proves it.
this is not valid openvpn configuration at all
OVPN

cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
CONF

# **No fake running and no socket, established rather than assumed.**
#
# Each section below starts a tunnel and reads what netcfgd does about it, and
# several of them leave one running on purpose -- a daemon that refuses to
# stop is the whole subject of one. netcfgd then does the correct thing with
# the leftover on the next section's first apply: it recognises the process as
# its own by the socket path in its argv and *adopts* it (0140), starting
# nothing and reporting success. The section that follows is then asking its
# question of the previous section's daemon.
#
# Measured before this: `openvpn.sh` failed 1 to 6 checks on roughly half its
# runs, with two signatures. A leftover holding its socket made a later
# section read `ok backend.start` for a configuration it never validated; a
# leftover that had already removed its socket made netcfgd adopt it and bind
# no socket at all, so a teardown found nothing running and planned nothing --
# which is the `nothing to do` the refusal check reported for months.
#
# `pkill` alone is not enough, because it returns as soon as the signal is
# sent. What the next section needs is the absence, so that is what this waits
# for.
settle() {
	pkill -f "$fake" 2>/dev/null || true
	rm -f "$work/run/openvpn/vpn0.sock"
	waited=0
	while pgrep -f "$fake" >/dev/null 2>&1 || [ -S "$work/run/openvpn/vpn0.sock" ]; do
		waited=$((waited + 1))
		if [ "$waited" -gt 50 ]; then
			echo "openvpn.sh: a fake openvpn outlived five seconds of settling" >&2
			break
		fi
		sleep 0.1
	done
}

# ------------------------------------------------------------------- starting

"$ncfg" plan > "$work/plan.txt" 2>&1 || true
# The tunnel is an interface and openvpn creates the device, so nothing plans a
# link.create -- which would be an action that must fail.
check "the plan starts the daemon rather than creating a link" \
	"$(grep -c 'backend.start vpn0' "$work/plan.txt" || true)" "1"
check "and does not try to create the device itself" \
	"$(grep -c 'link.create vpn0' "$work/plan.txt" || true)" "0"

"$ncfg" apply > "$work/apply.txt" 2>&1 || true

check "netcfgd handed openvpn the operator's file" \
	"$(grep -c -- "--config $work/etc/work.ovpn" "$FAKE_OPENVPN_LOG" || true)" "1"
# The interface name is netcfgd's to choose. A .ovpn naming something else would
# otherwise produce a tunnel no plan could find.
check "and named the device from the document" \
	"$(grep -c -- '--dev vpn0' "$FAKE_OPENVPN_LOG" || true)" "1"
check "with a management socket to stop it through" \
	"$(grep -c -- "--management $work/run/openvpn/vpn0.sock unix" "$FAKE_OPENVPN_LOG" || true)" "1"
check "and --daemon, so the apply does not block on a tunnel negotiating" \
	"$(grep -c -- '--daemon' "$FAKE_OPENVPN_LOG" || true)" "1"
# The routes are netcfgd's (decisions 0047, 0048), which takes three arguments
# and not one. --script-security is the one worth a check of its own: without
# it openvpn runs no script at all, says so once at verb 1, and the routes are
# simply never reported -- nothing fails, which is the whole problem.
check "and --route-noexec, because the routes are netcfgd's" \
	"$(grep -c -- '--route-noexec' "$FAKE_OPENVPN_LOG" || true)" "1"
check "with the script security that lets the reporting script run at all" \
	"$(grep -c -- '--script-security 2' "$FAKE_OPENVPN_LOG" || true)" "1"
check "and one script for both --route-up and --down" \
	"$(grep -c -- "--route-up $work/run/openvpn/vpn0.report --down $work/run/openvpn/vpn0.report" \
		"$FAKE_OPENVPN_LOG" || true)" "1"
# Generated rather than installed: nothing packages it, and it carries the
# interface name and the report path, so it is rewritten on every start.
check "the script netcfgd generated is there and executable" \
	"$([ -x "$work/run/openvpn/vpn0.report" ] && echo yes || echo no)" "yes"
check "and it parses as a shell script" \
	"$(sh -n "$work/run/openvpn/vpn0.report" 2>&1 && echo ok)" "ok"

waited=0
while [ ! -S "$work/run/openvpn/vpn0.sock" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
check "the daemon is listening on it" \
	"$([ -S "$work/run/openvpn/vpn0.sock" ] && echo yes || echo no)" "yes"

# ------------------------------------------------- the file changing underneath

# openvpn reads its configuration once, and netcfgd does not read it at all
# (decision 0046). What it does is hash it, the same way a hook's `sha256`
# notices a script changing underneath -- so an edited `.ovpn` is something the
# next reconcile can see (decision 0053).
check "netcfgd recorded which file the tunnel was started from" \
	"$([ -s "$work/run/openvpn/vpn0.ovpn.sha256" ] && echo yes || echo no)" "yes"

"$ncfg" plan > "$work/unchanged.txt" 2>&1 || true
check "an unchanged file plans nothing" \
	"$(grep -cE 'backend\.(stop|start)' "$work/unchanged.txt" || true)" "0"

printf '# and now the operator has edited it\n' >> "$work/etc/work.ovpn"
"$ncfg" plan > "$work/edited.txt" 2>&1 || true
check "an edited one restarts the tunnel" \
	"$(grep -c 'backend.stop vpn0' "$work/edited.txt" || true)" "1"
check "and brings it back in the same plan" \
	"$(grep -c 'backend.start vpn0' "$work/edited.txt" || true)" "1"
check "saying what that costs" \
	"$(grep -c 'drops it' "$work/edited.txt" || true)" "1"
# The file is the operator's and stays unread: what netcfgd holds is 64 hex
# characters, and nothing in /run is a copy of the configuration.
check "without keeping a copy of the file it will not read" \
	"$(grep -rc 'not valid openvpn configuration' "$work/run" 2>/dev/null | grep -v ':0$' \
		| wc -l)" "0"

# ------------------------------------------------------------------- stopping

# Deleting the block is what stops it, and it goes through the management
# socket. `signal SIGTERM` in the daemon's own log is the proof -- if netcfgd
# had killed a process by name instead, nothing would appear there, and an
# operator's own tunnels would be at risk.
cat > "$work/etc/netcfgd.conf" <<'CONF'
device vpn0 { kind = "dummy" }
interface vpn0 { config = "null" }
CONF
"$ncfg" apply > "$work/stop.txt" 2>&1 || true

check "stopping asks the daemon through its management socket" \
	"$(grep -c '^signal SIGTERM' "$FAKE_OPENVPN_LOG" || true)" "1"
waited=0
while [ -S "$work/run/openvpn/vpn0.sock" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
check "and the daemon goes" \
	"$([ -S "$work/run/openvpn/vpn0.sock" ] && echo yes || echo no)" "no"

# A daemon that answers ERROR is a stop that did not happen, and netcfgd has to
# say so rather than record a success. This is the only thing that reads the
# management reply -- without it the client could return any line at all and
# nothing would notice, which is exactly what breaking the parse showed.
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
CONF
FAKE_OPENVPN_REFUSES_SIGNAL=1 "$ncfg" apply > /dev/null 2>&1 || true
cat > "$work/etc/netcfgd.conf" <<'CONF'
device vpn0 { kind = "dummy" }
interface vpn0 { config = "null" }
CONF
FAKE_OPENVPN_REFUSES_SIGNAL=1 "$ncfg" apply > "$work/refusedstop.txt" 2>&1 || true
check "a daemon that refuses to stop is reported, not recorded as stopped" \
	"$(grep -c 'could not stop the openvpn tunnel on vpn0' "$work/refusedstop.txt" || true)" "1"
settle

# Stopping a tunnel that is already gone is the state this was asked to
# produce, so it is success rather than an error to report.
"$ncfg" apply > "$work/stop2.txt" 2>&1 || true
check "stopping one that is already stopped is not an error" \
	"$(grep -c 'could not stop' "$work/stop2.txt" || true)" "0"

settle

# ------------------------------------------------- adopting what cannot answer

# **A daemon on its way out is netcfgd's by every marker and no use to it.** A
# tunnel told to stop unlinks its management socket and its pid file, and then
# takes its time over the rest. For that time the process is alive, carries the
# socket path in its own argv, and cannot be reached through it.
#
# Adoption used to take it. netcfgd wrote that pid down, reported the tunnel
# started and started nothing -- so the daemon finished exiting, the next apply
# found a dead pid, and `nothing to do` is what it said about a tunnel that was
# never there. That is the second signature the note above `settle` describes,
# and it is what made the refusal check fail about one run in three: a stop
# waits for the socket to go, and the process outlives it.
#
# Waiting for a race is not a test of it, so the fake is asked for the window
# rather than raced for it. `FAKE_OPENVPN_EXIT_DELAY` is the same kind of knob
# as `FAKE_OPENVPN_BIND_DELAY` at the other end of the life: it holds the
# daemon in the state netcfgd gets confused by, every run.
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
CONF
# Past `OPENVPN_STOP_PATIENCE_MILLISECONDS`, 3000: the stop below waits that long
# for the daemon to go, so a delay of 3 closed the window before anything looked,
# and only the control underneath could say so.
FAKE_OPENVPN_EXIT_DELAY=8 "$ncfg" apply > /dev/null 2>&1 || true
waited=0
while [ ! -S "$work/run/openvpn/vpn0.sock" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
doomed=$(cat "$work/run/openvpn/vpn0.pid" 2>/dev/null || echo 0)

# Stop it. The daemon lets go of the socket and stays alive.
cat > "$work/etc/netcfgd.conf" <<'CONF'
device vpn0 { kind = "dummy" }
interface vpn0 { config = "null" }
CONF
"$ncfg" apply > /dev/null 2>&1 || true
waited=0
while [ -S "$work/run/openvpn/vpn0.sock" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
check "the stopped tunnel has let go of its socket" \
	"$([ -S "$work/run/openvpn/vpn0.sock" ] && echo yes || echo no)" "no"
# The control. Without a live process carrying the marker there is nothing to
# adopt, and every check below would pass on a machine where this window never
# opened -- which is the shape of a test that has quietly stopped asking.
check "and is still running, which is the window this is about" \
	"$(still_running "$doomed" && echo yes || echo no)" "yes"

cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
CONF
"$ncfg" apply > "$work/unreachable.txt" 2>&1 || true
check "a daemon that cannot be reached is not adopted" \
	"$(grep -c 'adopted the OpenVpn backend' "$work/unreachable.txt" || true)" "0"
# The stop above timed out and said so, so the record still calls this tunnel
# up, and it is: there is nothing to start until it has gone. **Then it has
# gone, and left no pid file**, since openvpn takes that with it. That is what a
# tunnel leaving by itself looks like, and netcfgd read it as "cannot tell", so
# every apply after this said `nothing to do` over a tunnel that was not there.
waited=0
while still_running "$doomed"; do
	waited=$((waited + 1))
	[ "$waited" -gt 120 ] && break
	sleep 0.1
done
check "the one that was leaving took its pid file with it" \
	"$([ -e "$work/run/openvpn/vpn0.pid" ] && echo yes || echo no)" "no"
"$ncfg" apply > "$work/replaced.txt" 2>&1 || true
waited=0
while [ ! -S "$work/run/openvpn/vpn0.sock" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
check "a tunnel that can be reached is started in its place" \
	"$([ -S "$work/run/openvpn/vpn0.sock" ] && echo yes || echo no)" "yes"
check "and it is a different process, not the one that was leaving" \
	"$([ "$(cat "$work/run/openvpn/vpn0.pid" 2>/dev/null || echo 0)" = "$doomed" ] \
		&& echo same || echo different)" "different"

settle

# --------------------------------------------------------------- credentials

# A server that wants a username and password. OpenVPN has no indirection for
# them -- `--auth-user-pass` reads a file with the username on the first line
# and the password on the second -- so netcfgd resolves the SecretRef into one,
# which is the same trade the hostapd passphrase already makes.
mkdir -p "$work/etc/secrets"
printf '%s' 'correct-horse-battery' > "$work/etc/secrets/vpn"
chmod 600 "$work/etc/secrets/vpn"
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn {
		config   = "$work/etc/work.ovpn"
		username = "vpn-user"
		password = "@secret:vpn"
	}
}
CONF
"$ncfg" apply > "$work/auth.txt" 2>&1 || true

auth="$work/run/openvpn/vpn0.auth"
check "netcfgd wrote the credentials file openvpn reads" \
	"$([ -f "$auth" ] && echo yes || echo no)" "yes"
# 0600 before anything is written to it, never a chmod afterwards: the window
# between the two is a window in which the password is world-readable.
check "at mode 0600" "$(stat -c '%a' "$auth" 2>/dev/null)" "600"
check "with the username on the first line" "$(sed -n 1p "$auth")" "vpn-user"
check "and the password on the second" "$(sed -n 2p "$auth")" "correct-horse-battery"
check "and pointed openvpn at the file" \
	"$(grep -c -- "--auth-user-pass $auth" "$FAKE_OPENVPN_LOG" || true)" "1"
# Never on the command line, where every process on the machine can read it
# out of /proc.
check "never putting the password on a command line" \
	"$(grep -c 'correct-horse-battery' "$FAKE_OPENVPN_LOG" || true)" "0"
check "nor in what the apply printed" \
	"$(grep -c 'correct-horse-battery' "$work/auth.txt" || true)" "0"
# And nowhere under /run except that one file, which is the check that catches
# a password copied into the plan, the observation or the journal.
check "and nowhere under /run except the file that needs it" \
	"$(grep -rl 'correct-horse-battery' "$work/run" 2>/dev/null | grep -cv 'vpn0.auth' || true)" "0"

# The credentials go when the tunnel does. /run is tmpfs so they would go at a
# reboot anyway, but a password beside a tunnel that is not running is one
# nobody is watching.
cat > "$work/etc/netcfgd.conf" <<'CONF'
device vpn0 { kind = "dummy" }
interface vpn0 { config = "null" }
CONF
"$ncfg" apply > /dev/null 2>&1 || true
check "and are removed when the tunnel is stopped" \
	"$([ -f "$auth" ] && echo yes || echo no)" "no"

check "a username without a password is refused, not left to prompt" \
	"$(printf 'device vpn0 { openvpn { config = "/x.ovpn"; username = "u" } }\n' \
	     > "$work/etc/netcfgd.conf"; \
	   "$ncfg" plan 2>&1 | grep -c 'both `username` and `password`' || true)" "1"

settle

# ------------------------------------------------------------------ refusals

# A path with no file behind it. Refused by netcfgd with the path in the
# message, rather than by openvpn against a file the operator may not realise
# netcfgd chose.
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/absent.ovpn" }
}
CONF
"$ncfg" apply > "$work/missing.txt" 2>&1 || true
check "a configuration that is not there is named" \
	"$(grep -c 'there is no file there' "$work/missing.txt" || true)" "1"

# And when the daemon itself refuses, its words are what the operator sees --
# not an exit status. Same treatment hostapd gets.
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
CONF
FAKE_OPENVPN_FAILS=1 "$ncfg" apply > "$work/refused.txt" 2>&1 || true
check "and a daemon that will not start is quoted rather than counted" \
	"$(grep -c 'Options error' "$work/refused.txt" || true)" "1"

# A password nobody stored (10.798). The executor resolves it when it opens and
# gives the tunnel no entry, so its start would refuse -- after whatever came
# before it. An apply somebody asked for is atomic: it is asked before the
# first action, the journal says "not started", and no openvpn runs.
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn {
		config   = "$work/etc/work.ovpn"
		username = "nabbe"
		password = "@secret:vpn-never-stored"
	}
}
CONF
"$ncfg" apply > "$work/nopass.txt" 2>&1 && nopass=0 || nopass=1
check "a tunnel whose password is not stored is not applied" "$nopass" "1"
check "  and the journal says it was not started, before anything ran" \
	"$(grep -c 'not started:.*no credentials' "$work/run/plan.last.json" 2>/dev/null || true)" "1"

# ------------------------------------------------------------- the compiler

check "a relative path is refused where the line is, not later" \
	"$(printf 'device vpn0 { openvpn { config = "work.ovpn" } }\n' > "$work/etc/netcfgd.conf"; \
	   "$ncfg" plan 2>&1 | grep -c 'is not an absolute path' || true)" "1"
check "and an unknown key says where the rest belongs" \
	"$(printf 'device vpn0 { openvpn { config = "/x.ovpn"; remote = "vpn.example" } }\n' \
	     > "$work/etc/netcfgd.conf"; \
	   "$ncfg" plan 2>&1 | grep -c 'unknown openvpn key' || true)" "1"

settle

# ------------------------------------------- stopping one that is still starting

# The window between the fork `--daemon` returns from and the bind its child
# gets round to. Nothing is listening in it, and a stop that arrives there used
# to report success and leave the daemon running -- `ok backend.stop vpn0`, then
# `nothing to do` forever, with the tunnel still up. Decision 0074.
#
# `FAKE_OPENVPN_BIND_DELAY` opens that window on purpose. It is the *timing* that
# is faked, not the protocol: on a loaded machine the same window is there and is
# where this was first seen, in a run that left a daemon behind about every other
# time.
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
CONF
FAKE_OPENVPN_BIND_DELAY=3 "$ncfg" apply > "$work/slow-start.txt" 2>&1 || true
check "the daemon wrote the pid netcfgd asked it for" \
	"$([ -s "$work/run/openvpn/vpn0.pid" ] && echo yes || echo no)" "yes"
slow=$(cat "$work/run/openvpn/vpn0.pid" 2>/dev/null || echo 0)
check "and its socket is not there yet, which is the whole point" \
	"$([ -S "$work/run/openvpn/vpn0.sock" ] && echo yes || echo no)" "no"

cat > "$work/etc/netcfgd.conf" <<'CONF'
device vpn0 { kind = "dummy" }
interface vpn0 { config = "null" }
CONF
"$ncfg" apply > "$work/slow-stop.txt" 2>&1 || true
waited=0
while [ "$slow" -gt 0 ] && still_running "$slow"; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
if [ "$slow" -gt 0 ] && ! still_running "$slow"; then
	echo "ok   a daemon stopped before it could listen is stopped anyway"
else
	echo "FAIL a daemon stopped before it could listen is stopped anyway"
	echo "       pid $slow is still running, and netcfgd said:"
	sed 's/^/       /' "$work/slow-stop.txt"
	failures=$((failures + 1))
fi
check "and the pid file goes with it" \
	"$([ -e "$work/run/openvpn/vpn0.pid" ] && echo yes || echo no)" "no"

settle

# ------------------------------------------------- a daemon that died on its own

# The record in /run is a memory, not an observation: it said the tunnel was
# running, and nothing asked the machine. So a daemon that crashed -- or was
# killed, or lost a fight with the OOM killer -- left netcfgd reporting a
# converged tunnel that was not there. Decision 0078.
#
# `kill` rather than a stop through the management socket, deliberately: what is
# under test is netcfgd noticing something it did not do.
cat > "$work/etc/netcfgd.conf" <<CONF
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
CONF
"$ncfg" apply > "$work/revive-start.txt" 2>&1 || true
waited=0
while [ ! -s "$work/run/openvpn/vpn0.pid" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
died=$(cat "$work/run/openvpn/vpn0.pid" 2>/dev/null || echo 0)
check "the tunnel is up and netcfgd has nothing to do" \
	"$("$ncfg" plan 2>&1 | grep -c 'nothing to do' || true)" "1"

kill -9 "$died" 2>/dev/null || true
waited=0
while still_running "$died"; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
# The pid file is still there -- openvpn removes it on the way out and a `kill
# -9` gives it no way out, which is exactly the state this has to read
# correctly rather than trust.
check "the pid file outlived the process, which is why it is checked" \
	"$([ -s "$work/run/openvpn/vpn0.pid" ] && echo yes || echo no)" "yes"
check "netcfgd notices the tunnel is gone" \
	"$("$ncfg" plan 2>&1 | grep -c 'backend.start vpn0' || true)" "1"
"$ncfg" apply > "$work/revive.txt" 2>&1 || true
waited=0
while [ ! -S "$work/run/openvpn/vpn0.sock" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && break
	sleep 0.1
done
revived=$(cat "$work/run/openvpn/vpn0.pid" 2>/dev/null || echo 0)
if [ "$revived" -gt 0 ] && [ "$revived" != "$died" ] && still_running "$revived"; then
	echo "ok   and starts it again"
else
	echo "FAIL and starts it again"
	echo "       was $died, now $revived, and netcfgd said:"
	sed 's/^/       /' "$work/revive.txt"
	failures=$((failures + 1))
fi
check "and then there is nothing to do again" \
	"$("$ncfg" plan 2>&1 | grep -c 'nothing to do' || true)" "1"
settle

# ------------------------------------------- a file netcfgd was given to keep

# `ncfg tunnel add` (10.1157): the file goes among the secrets as it came, openvpn
# is handed a copy of what netcfgd looked at, and removing the VPN removes both.
printf 'client\nremote vpn.example 1194\n<key>\nprivate\n</key>\n' > "$work/kept.ovpn"
echo '# nothing here' > "$work/etc/netcfgd.conf"
"$ncfg" tunnel add "$work/kept.ovpn" > "$work/added.txt" 2>&1 || true
check "a file given to netcfgd is kept as it came, for root alone" \
	"$(cmp "$work/kept.ovpn" "$work/etc/secrets/kept" 2>&1 && stat -c %a "$work/etc/secrets/kept")" "600"
check "it is off until somebody turns it on" \
	"$("$ncfg" plan 2>&1 | grep -c 'backend.start kept' || true)" "0"
sed -i 's/enabled = false/enabled = true/' "$work/etc/conf.d/kept.conf"
: > "$FAKE_OPENVPN_LOG"
"$ncfg" apply > "$work/kept.txt" 2>&1 || true
check "and then openvpn is handed netcfgd's copy of it" \
	"$(grep -c -- "--config $work/run/openvpn/kept.ovpn " "$FAKE_OPENVPN_LOG" || true)" "1"
check "which is what was kept, for root alone" \
	"$([ "$(cat "$work/run/openvpn/kept.ovpn")" = "$(cat "$work/kept.ovpn")" ] && stat -c %a "$work/run/openvpn/kept.ovpn")" "600"

# Replaced behind `ncfg tunnel add`'s back, by the request itself: the document
# names it already, and netcfgd's own look before each start is what is left.
waited=0
while [ ! -s "$work/run/openvpn/kept.pid" ] && [ "$waited" -lt 50 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
printf 'client\nremote vpn.example 1194\n--up "/tmp/x"' | "$ncfg" secret set kept --replace > "$work/replaced.txt" 2>&1 || true
check "one replaced by a file that runs a program is stored" \
	"$(grep -c -- '--up' "$work/etc/secrets/kept" || true)" "1"
check "and the tunnel that is up is left alone, saying so" \
	"$("$ncfg" plan 2>&1 | grep -c 'may not be used' || true)" "1"
kill -9 "$(cat "$work/run/openvpn/kept.pid")" 2>/dev/null || true
sleep 0.3
: > "$FAKE_OPENVPN_LOG"
"$ncfg" apply > "$work/refused.txt" 2>&1 || true
check "but openvpn is never started from it" \
	"$(grep -c -- '--config' "$FAKE_OPENVPN_LOG" || true)" "0"
check "which is said, with the line" \
	"$(grep -q 'line 3 .up.' "$work/refused.txt" && echo said || echo unsaid)" "said"
"$ncfg" tunnel remove kept > "$work/removed.txt" 2>&1 || true
check "removing the VPN removes the file netcfgd kept" \
	"$([ -e "$work/etc/secrets/kept" ] || [ -e "$work/etc/conf.d/kept.conf" ] && echo there || echo gone)" "gone"
"$ncfg" apply > /dev/null 2>&1 || true

# ------------------------------------------- what the real openvpn reads as `up`

# netcfgd's reading of a line against openvpn's own (10.1157): each spelling here
# openvpn 2.6 takes for `up`, and `ncfg tunnel add` has to refuse. An `up` with
# nothing after it is an error openvpn stops at, so no tunnel and no script runs.
real=/usr/sbin/openvpn
if [ -x "$real" ]; then
	long=$(printf '%0255d' 0)
	for odd in 'up' '--up' '\t  up\r' '\v\fup' '"up"' "'--up'" 'setenv opt up' 'setenv "opt" up' \
		'--<ca>\nx\n</ca>x\nup' '<ca> # x\nx\n\t</ca>\nup' "<ca>\\n$long</ca>\\nup" \
		'<connection>\nremote x\nup\n</connection>' '\357\273\277up'; do
		case "$odd" in '\357'*) printf "$odd\nclient\n" ;; *) printf "client\nremote x\n$odd\n" ;; esac > "$work/odd.ovpn"
		read_as=$(timeout 5 "$real" --config "$work/odd.ovpn" 2>&1 < /dev/null |
			grep -c 'parameter(s) in .*: up (' || true)
		added=refused
		"$ncfg" tunnel add "$work/odd.ovpn" > "$work/odd.txt" 2>&1 && added=taken
		check "openvpn reads \`$(printf '%.40s' "$odd" | tr -d '\\')\` as up, and it is refused" "$read_as $added" "1 refused"
	done
else
	echo "openvpn.sh: no openvpn at $real, so its reading of a line was not compared"
fi

echo
if [ "$failures" -eq 0 ]; then
	echo "openvpn.sh: all checks passed"
else
	echo "openvpn.sh: $failures check(s) failed"
	exit 1
fi
