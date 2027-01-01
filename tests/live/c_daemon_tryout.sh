#!/bin/sh
# Run the C port's daemon on this machine, with something watching that can
# hand the machine back.
#
#     sudo sh tests/live/c_daemon_tryout.sh            # 15 minutes, then back
#     sudo sh tests/live/c_daemon_tryout.sh --dry-run  # say it, do none of it
#
# ## What this is for
#
# This build's reconcile loop runs by default now (0265). It did not always:
# `--try-the-c-daemon` used to be the only way to start it, because no netcfgd
# written in C had run a machine and a loop is the one part of the program that
# acts with nobody at the keyboard. This script is the "somebody watching" that
# refusal asked for, and **removing the refusal did not remove the need for
# it** -- it is still the only arrangement here that lets a real machine carry
# a C daemon for a while with something ready to hand the network back. It is
# not a test in the `make check` sense; it proves nothing on its own.
#
# ## What it does to the machine, and what it undoes
#
# In order, and each step is undone by `restore` however this ends -- the
# deadline, Ctrl-C, a lost network, or the C daemon exiting on its own:
#
#   1. records whether `netcfgd.service` is running, so the state to go back
#      to is what was here rather than what this script assumes;
#   2. stops it. **wpa_supplicant and dhcpcd keep running**: the unit is
#      `KillMode=process`, deliberately (0134, 0142), and that is what makes
#      this survivable -- the association is not netcfgd's to hold;
#   3. starts the C daemon with `--no-apply-on-start`, so it observes,
#      adopts what is already running, and changes nothing until asked;
#   4. watches the network. Every INTERVAL seconds it pings the default
#      gateway and resolves a name; FAILURES consecutive misses and it falls
#      back;
#   5. falls back: SIGTERM to the C daemon, `systemctl start netcfgd`, and
#      waits for the network to come back -- reporting how long that took,
#      which is the number worth knowing.
#
# **`/run/netcfgd` is wiped when the unit stops** (`RuntimeDirectoryPreserve=
# restart` keeps it across a restart and not across a stop), so the C daemon
# starts with no ownership record and no supplicant pid file. That is the case
# `ncfg_supplicant_adopt` exists for: the surviving supplicant still carries
# `-P /run/netcfgd/supplicant/<iface>.pid` in its own argv and still answers on
# its control socket, so the C daemon finds it by that marker and adopts it
# rather than starting a second one. Two supplicants on one radio drop the
# association, which is the failure this whole arrangement is arranged around.
#
# ## What it does not do
#
# It does not switch networks, apply anything, or edit the configuration. That
# is the operator's to type once this is running -- `ncfg wifi connect`,
# `ncfg apply`, `ncfg plan` -- and this is what is underneath when they do.
set -eu

name=c_daemon_tryout.sh
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

# How long between checks, how many misses before handing back, and how long
# the whole tryout lasts. Every loop in this script is bounded by one of them:
# a supervisor that can run for ever is the thing it is supposed to prevent.
interval=5
failures=3
minutes=15
dry_run=

while [ $# -gt 0 ]; do
	case "$1" in
	--dry-run) dry_run=yes ;;
	--interval) interval=${2:?--interval needs a value}; shift ;;
	--failures) failures=${2:?--failures needs a value}; shift ;;
	--minutes) minutes=${2:?--minutes needs a value}; shift ;;
	-h|--help) sed -n '2,12p' "$0"; exit 0 ;;
	*) echo "$name: unknown argument \`$1'" >&2; exit 2 ;;
	esac
	shift
done

say() { echo "$name: $*"; }
die() { echo "$name: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "this has to run as root: it stops and starts a daemon"

# **The daemon is a parameter, which is this project's rule for every program
# it starts** -- `backend_internal.h` records what its absence cost elsewhere:
# a check that meant to drive a stand-in reached the machine's real daemon and
# proved nothing. Here it is what lets `c_daemon_watch.sh` drive this script's
# decisions without a netcfgd of any kind.
daemon=${NCFG_TRYOUT_DAEMON:-$repo/c/netcfgd}
[ -x "$daemon" ] || die "the C daemon is not built -- run make -C c"
command -v systemctl >/dev/null 2>&1 || die "no systemctl; this script knows only systemd"

# The gateway to ping and the name to resolve, read once from the machine as it
# is *now* -- before anything is stopped. Reading them later would read them
# from whatever state the tryout had reached, which is the state under test.
gateway=$(ip route show default 2>/dev/null | awk '/default/ {print $3; exit}')
[ -n "$gateway" ] || die "this machine has no default route, so there is nothing to watch"
resolve=${NCFG_TRYOUT_NAME:-deb.debian.org}
device=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')

# **`getent` is glibc's, and this script's audience is not.** musl has none --
# Alpine ships one only in `musl-utils` -- so the resolver probe below returned
# non-zero for every look on a musl machine and the tryout never saw the
# network come back. Measured 2026-10-23: nine of `c_daemon_watch.sh`'s checks
# failed on Alpine because of this one line, every one of them about a network
# that was up. netcfgd is written for machines that have no systemd, and those
# are frequently the machines that have no glibc either.
#
# The first probe that EXISTS is the one used, and a machine with none stops
# rather than quietly dropping the name check: an absent probe must never read
# as a resolution failure, which is the shape that cost the nine checks.
resolve_probe=
for candidate in getent nslookup host; do
	if command -v "$candidate" >/dev/null 2>&1; then
		resolve_probe=$candidate
		break
	fi
done
[ -n "$resolve_probe" ] ||
	die "no getent, nslookup or host, so a name cannot be resolved to test with"

say "watching $gateway via ${device:-?}, resolving $resolve with $resolve_probe"
say "checks every ${interval}s, handing back after $failures misses, for $minutes minutes"

# ------------------------------------------------------------------- the net

reachable() {
	ping -c 1 -W 2 -n "$gateway" >/dev/null 2>&1 || return 1
	# A name, because a gateway that answers on a link carrying nothing else
	# is exactly the half-up state a ping alone calls healthy.
	case "$resolve_probe" in
	getent)   getent hosts "$resolve" >/dev/null 2>&1 || return 1 ;;
	nslookup) nslookup "$resolve" >/dev/null 2>&1 || return 1 ;;
	host)     host "$resolve" >/dev/null 2>&1 || return 1 ;;
	esac
	return 0
}

# Wait for the network to be back **and stay back**, bounded. Answers 0 with
# the seconds it took, 1 with the seconds it gave up after.
#
# **Consecutive successes, after a settle, and that is not belt and braces.**
# The first version asked once, straight after `systemctl start netcfgd`, and
# on the machine this was written for it answered yes and printed "the network
# came back after 0s" -- into a window where the network had not gone yet.
# Measured from the journal afterwards: the Rust daemon adopts the running
# supplicant and then re-hands it its networks, which makes wpa_supplicant
# disconnect (`locally_generated=1`) and re-associate; the default route was
# gone for eight seconds *after* this script had said everything was fine and
# exited. A check that passes on the state the restart is about to replace is
# not a check.
STABLE_SETTLE=3
STABLE_RUNS=3

wait_for_net() {
	limit=${1:-60}
	waited=0
	good=0
	sleep "$STABLE_SETTLE"
	waited=$STABLE_SETTLE
	while [ "$waited" -lt "$limit" ]; do
		if reachable; then
			good=$((good + 1))
			if [ "$good" -ge "$STABLE_RUNS" ]; then
				echo "$waited"
				return 0
			fi
		else
			# One miss and the count starts again: what is being waited for
			# is a network that stays, and a flap is not that.
			good=0
		fi
		sleep 2
		waited=$((waited + 2))
	done
	echo "$waited"
	return 1
}

# --------------------------------------------------------------- the daemons

was_active=
c_pid=
restored=

restore() {
	# Idempotent: it is the exit trap and the fallback both, and either may
	# have run first.
	[ -z "$restored" ] || return 0
	restored=yes
	if [ -n "$c_pid" ] && kill -0 "$c_pid" 2>/dev/null; then
		say "stopping the C daemon (pid $c_pid)"
		kill -TERM "$c_pid" 2>/dev/null || true
		# Bounded, then SIGKILL: a daemon that will not stop must not keep the
		# machine while this script waits for it.
		waited=0
		while [ "$waited" -lt 10 ] && kill -0 "$c_pid" 2>/dev/null; do
			sleep 1
			waited=$((waited + 1))
		done
		kill -KILL "$c_pid" 2>/dev/null || true
	fi
	if [ "$was_active" = active ]; then
		say "starting the installed daemon again"
		systemctl start netcfgd || say "WARNING: systemctl start netcfgd failed"
		if took=$(wait_for_net 60); then
			say "the network is back and steady after ${took}s"
		else
			say "WARNING: the network is not steady after ${took}s -- look at it"
		fi
	else
		say "netcfgd.service was not running before this, so it is left stopped"
	fi
}

trap 'restore' EXIT
trap 'exit 1' HUP INT PIPE TERM

was_active=$(systemctl is-active netcfgd 2>/dev/null || true)
say "netcfgd.service is currently: ${was_active:-unknown}"

if ! reachable; then
	die "the network is already down by this script's own test; fix that first"
fi

if [ -n "$dry_run" ]; then
	say "--dry-run: would stop netcfgd.service, start"
	say "  $daemon --no-apply-on-start"
	say "  and watch $gateway plus $resolve, handing back on $failures misses"
	restored=yes   # nothing was changed, so there is nothing to put back
	exit 0
fi

say "stopping netcfgd.service (the supplicant and the client keep running)"
systemctl stop netcfgd

# **One log per run**, rather than one name appended to for ever. The first
# version wrote `/tmp/netcfgd-c-tryout.log` every time -- and `c_daemon_watch.sh`
# drives this script with a *fake* daemon, so the evidence from a real run came
# back with fifteen lines of stub output above it. A log somebody reads to find
# out what the C daemon did must not be a log anything else has written to.
# **The X's go last, because busybox `mktemp` takes no suffix.** This read
# `...XXXXXX.log` until 2026-10-23, which GNU coreutils accepts and places the
# suffix for; busybox answers `mktemp: : Invalid argument` and writes nothing,
# so `$log` was empty, the redirect below failed, the daemon never started and
# nine of `c_daemon_watch.sh`'s checks failed on Alpine -- about a supervisor
# that was working. The `.log` is gone rather than moved, since nothing reads
# the name.
log=$(mktemp "${TMPDIR:-/tmp}/netcfgd-c-tryout-XXXXXX")
say "starting the C daemon, log in $log"
"$daemon" --no-apply-on-start >>"$log" 2>&1 &
c_pid=$!
sleep 2
if ! kill -0 "$c_pid" 2>/dev/null; then
	say "the C daemon exited immediately; the last of $log:"
	tail -5 "$log" >&2 || true
	exit 1
fi
say "the C daemon is running as pid $c_pid"
# **The build tree's binaries, by path.** `/usr/bin/ncfg` is the installed
# one, and it speaks the same protocol -- so it will
# talk to the C daemon happily, and `ncfg apply` without a window will not
# reach the daemon at all: that path applies in the client's own process and
# takes the apply lock itself. What releases this daemon's `--no-apply-on-start`
# hold, and what makes *it* do the work, is an apply request over the socket,
# which is what `--confirm-within` sends.
say "it applies nothing until asked. Read first:"
say "  sudo $repo/c/ncfg status     # what it sees"
say "  sudo $repo/c/ncfg plan       # what it would do, changing nothing"
say "  sudo $repo/c/ncfg wifi status"
say "then, to make *this daemon* apply -- and arm a window that puts it back"
say "on its own if nobody confirms:"
say "  sudo $repo/c/ncfg apply --confirm-within 60"
say "  sudo $repo/c/ncfg confirm    # keep it, before the 60s are up"
say "  sudo $repo/c/ncfg revert     # or put it back now"
say "and to switch networks:"
say "  sudo $repo/c/ncfg wifi connect <ssid>"
say "Ctrl-C hands the machine back. A switch drops the association on purpose,"
say "so run this with --failures 6 if the new network is slow to come up."

# ------------------------------------------------------------------ watching

deadline=$(( $(date +%s) + minutes * 60 ))
missed=0
while [ "$(date +%s)" -lt "$deadline" ]; do
	if ! kill -0 "$c_pid" 2>/dev/null; then
		say "the C daemon exited on its own; handing back"
		tail -5 "$log" >&2 || true
		exit 1
	fi
	if reachable; then
		if [ "$missed" -gt 0 ]; then
			say "the network answered again after $missed miss(es)"
		fi
		missed=0
	else
		missed=$((missed + 1))
		say "no network ($missed of $failures)"
		if [ "$missed" -ge "$failures" ]; then
			say "handing the machine back to the installed daemon"
			exit 1
		fi
	fi
	sleep "$interval"
done

say "the $minutes minutes are up; handing back"
