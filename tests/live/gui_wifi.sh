#!/bin/sh
# The GUI's wifi view against a real daemon, driven by its own buttons.
#
# WHY THIS FILE EXISTS
#   "The buttons don't work properly" is a report nothing in this repository
#   could have answered. The probes under `gui/tests/` are widget logic with no
#   daemon: they check that a state produces a rendering, given the state.
#   Whether the state ever arrives -- whether `scan` fills the table, whether
#   `activate radio` leaves a supplicant running -- is a join between the view,
#   the C client, the socket and the daemon, and every fault this milestone was
#   in a join.
#
#   `wifi_journey.sh` does the same for the command line. This is the other
#   client, and it is the one the report was about.
#
# WHAT IT NEEDS, AND WHAT IT SKIPS FOR
#   Qt, which most machines running `make live` will not have. A skip here is
#   honest: the GUI is behind a build profile in packaging too, so a machine
#   without Qt is one that never builds it.
#
# POSIX sh, not bash: this runs wherever the project does.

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
	# Unlike the other live scripts, NCFG_LIVE does *not* make this fatal: Qt
	# is a real dependency a machine may reasonably not have, where python3
	# and iproute2 are not. A suite that refused to run without Qt would make
	# the GUI's absence break the daemon's tests.
	echo "gui_wifi.sh: skipping: $1"
	exit 0
}

command -v qmake6 >/dev/null 2>&1 || skip "qmake6 is not installed (apt install qt6-base-dev)"
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
command -v python3 >/dev/null 2>&1 || skip "python3 is not installed"
command -v ip >/dev/null 2>&1 || skip "iproute2 is not installed"

# The C client the view links, and the probes that link it.
#
# **Built before the namespace, by the Makefile, not here.** Under
# `unshare -rn` as root the tree's own files belong to an unmapped user, so
# every write into it is refused -- `make -C client` fails with "cannot create
# .build-flags.candidate: Permission denied", and this script skipped on it.
# Measured: on the machine this was written on, that skip meant the GUI's live
# probes had never once run under `make live`. A test that cannot run is a test
# that cannot disagree, which is the same fault this file's own comments
# record about the tests it contains.
#
# So the build is attempted and its failure is not fatal by itself: what is
# fatal is a probe that is not there afterwards. Run through `make live` the
# Makefile has just built both outside the namespace, and this attempt is a
# no-op; run by hand outside one it does the building.
build_log=$(mktemp "${TMPDIR:-/tmp}/ncfg-guiw-build.XXXXXX")
# The next trap takes over from this one.
trap 'rm -f "$build_log"' EXIT
trap 'exit 1' HUP INT PIPE TERM
make -C "$repo/client" > "$build_log" 2>&1 || true
[ -f "$repo/client/libncfg_client.a" ] || {
	cat "$build_log" >&2
	rm -f "$build_log"
	skip "the C client is not built (make -C client)"
}

# Found rather than listed, the way `gui/Makefile` finds the headless probes,
# so a fourth needs no edit here. Each gets its own build directory: two qmake
# projects in one directory overwrite each other's Makefile.
probes=$(ls "$repo"/gui/tests/live/*.pro 2>/dev/null || true)
[ -n "$probes" ] || skip "no probes found under gui/tests/live"

for project in $probes; do
	name=$(basename "$project" .pro)
	probe_build="$repo/gui/tests/live/build/$name"
	mkdir -p "$probe_build"
	# **A probe that will not compile is a failure, not a skip.** The skip was
	# written for a machine without a complete Qt, and it caught something
	# else entirely: a probe gone stale against the code it tests. When 0154
	# removed a network's `priority`, `live_network_dialog` stopped compiling
	# and this line turned that into "skipping" -- which silently stopped all
	# five probes running, including the ones that still built.
	#
	# The two are told apart by asking whether Qt is there, once, above. Past
	# that point a build failure is the tree's fault and says so.
	(cd "$probe_build" && qmake6 "$project" >/dev/null 2>&1 && make -j8 >> "$build_log" 2>&1) || true
	# **The artifact, not the build's exit status.** The build is refused
	# outright inside the namespace (see above), so its failure says nothing;
	# a probe that is missing afterwards says everything, and a probe that is
	# present was built by the Makefile a moment ago.
	[ -x "$probe_build/$name" ] || {
		cat "$build_log" >&2
		echo "gui_wifi.sh: FAIL: $name is not built" >&2
		echo "gui_wifi.sh:   qt6 is present, so this is a stale probe rather" >&2
		echo "gui_wifi.sh:   than a missing dependency; build it by hand to see" >&2
		exit 1
	}
done

rm -f "$build_log"

# Short, because a unix socket path has to fit in SUN_LEN.
work=$(mktemp -d /tmp/ncfg-guiw.XXXXXX)
daemon=
dummy=

cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null || true
	wait "$daemon" 2>/dev/null || true
	# **Every client netcfgd started, not only the supplicants.** netcfgd
	# records a pid at `$work/run/<program>/<iface>.pid` for udhcpc, odhcp6c,
	# dhcpcd and pppd exactly as it does for the supplicant, and a loop that
	# globbed `supplicant` alone left the rest orphaned to init -- holding a
	# work directory this trap then deleted, so they ran on with their stdout
	# pointing at a log that no longer existed. Measured across a day of
	# running the suite: 55 such processes, the oldest 23 hours.
	#
	# Killed only where the pid is still the process the file names. A pid
	# file outlives the process it names and pids are recycled, so a blind
	# kill can reach something else entirely; requiring this run's work
	# directory in the command line is netcfgd's own ownership test, and it
	# costs one read. `cat | tr` rather than a redirection because with `<`
	# it is the shell that complains about a missing file, and its complaint
	# does not go through the redirection -- which `helper.sh` found first.
	for pidfile in "$work"/run/*/*.pid; do
		[ -e "$pidfile" ] || continue
		pid=$(cat "$pidfile" 2>/dev/null) || continue
		case "$(cat "/proc/$pid/cmdline" 2>/dev/null | tr -d '\0')" in
		*"$work"*) kill "$pid" 2>/dev/null || true ;;
		esac
	done
	rm -rf "$work"
	# The dummy, where this run is what made it. Under `make live` the whole
	# script is inside `unshare -rn` and the link goes with the namespace, so
	# for a year nothing missed this; run by hand -- which is how a probe gets
	# debugged -- it stayed behind, and the *next* run then failed to create
	# it and skipped. A suite that skips because its own leftovers are in the
	# way reports success exactly as loudly as one that ran.
	[ -n "$dummy" ] && ip link del "$dummy" 2>/dev/null
	return 0
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

dummy=
ip link add radio0 type dummy 2>/dev/null ||
	skip "cannot create a dummy link; if radio0 is left over, ip link del radio0"
dummy=radio0
ip link set radio0 up
mkdir -p "$work/sys/radio0/wireless" "$work/etc/conf.d" "$work/run" "$work/ctrl"
cp "$repo/tests/live/fake_supplicant.py" "$work/fake_supplicant"
chmod +x "$work/fake_supplicant"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
export NCFG_SYS_CLASS_NET="$work/sys"
export NCFG_WPA_CTRL_DIR="$work/ctrl"
export NCFG_WPA_SUPPLICANT="$work/fake_supplicant"
export QT_QPA_PLATFORM=offscreen
# Where `contention.rs` looks for the files other managers leave. Pointed at
# the fixture so a probe can invent a NetworkManager without one being
# installed -- and, more to the point, without one being *running*, which on a
# developer's machine it usually is.
export NCFG_RUN_ROOT="$work/runroot"
mkdir -p "$work/runroot"
# The index, because every daemon in `contention.rs` keys its state by ifindex
# rather than by name: an interface can be renamed and the index cannot.
# From `ip`, not from /sys: inside `unshare -rn` the /sys/class/net tree still
# shows the *parent* namespace's links unless /sys is remounted, so the dummy
# created a moment ago is not there. That is the same reason the fake sysfs
# override exists at all, and it is worth knowing before writing any test that
# expects to find a namespaced interface under /sys.
NCFG_TEST_RADIO_INDEX=$(ip -o link show radio0 | cut -d: -f1 | tr -d ' ')
export NCFG_TEST_RADIO_INDEX

# Nothing configured, which is the state the report came from.
: > "$work/etc/netcfgd.conf"

# **A NetworkManager that is running, for the contention banner to be about.**
#
# 0145 made a claim need a live process as well as a state file: NM leaves
# /run/NetworkManager/devices/* behind with `managed=true` when it stops, and
# netcfgd declining a radio on behalf of a daemon that had already exited left
# a machine with no network manager at all.
#
# The C++ test writes and removes the *device file* to make the banner appear
# and go; this supplies the process half for the whole run, because a `comm`
# that never changes cannot be what makes the banner flicker. It goes here
# rather than in the test for a mechanical reason: the banner comes out of the
# daemon's plan, so the daemon's NCFG_PROC is the one consulted.
mkdir -p "$NCFG_RUN_ROOT/proc/424"
printf 'NetworkManager\n' > "$NCFG_RUN_ROOT/proc/424/comm"
export NCFG_PROC="$NCFG_RUN_ROOT/proc"

# A link-detection script for the interface dialog to find. The dialog reads
# a directory rather than carrying a list, so the probe needs one it can write
# to: /etc is not writable here and a test that reordered the real lookup would
# be exercising something the shipped program does not do.
# It goes in the *daemon's* config directory, because the gui asks netcfgd for
# the list rather than reading a directory of its own. That is the property
# worth testing: a client that listed its own /etc would show the machine it
# runs on while configuring a different one.
mkdir -p "$NCFG_CONFIG_DIR/probe"
cat > "$NCFG_CONFIG_DIR/probe/example" <<'PROBE'
#!/bin/sh
exit 0
PROBE
chmod +x "$NCFG_CONFIG_DIR/probe/example"

# Named for the probes, which read the joins the fake supplicant prints
# into it: `live_wifi` asks that adding a network joins it (10.774).
export NCFG_TEST_DAEMON_LOG="$work/daemon.log"
"$build/netcfgd" $daemon_flags > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
while [ ! -e "$work/run/fuzznet.sock" ]; do
	waited=$((waited + 1))
	if [ "$waited" -gt 60 ]; then
		cat "$work/daemon.log" >&2
		echo "gui_wifi.sh: the daemon never started" >&2
		exit 1
	fi
	sleep 0.1
done

failed=0
for project in $probes; do
	name=$(basename "$project" .pro)
	"$repo/gui/tests/live/build/$name/$name" || failed=1
done
if [ "$failed" -ne 0 ]; then
	echo "gui_wifi.sh: the daemon those probes were talking to said:" >&2
	tail -8 "$work/daemon.log" >&2
	exit 1
fi
