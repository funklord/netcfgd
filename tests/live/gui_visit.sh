#!/bin/sh
# gui_visit.sh -- the window logging in to a real netcfgd that is none of this
# person's (project.md 10.1049): `gui/tests/visit/live_visit`, with the real `ncfg`
# for what the window runs. Run by `make live`, in a network namespace.
#
# HOW IT STOPS: the daemon is under `timeout -k 2 170`, each probe under 70; the one
# wait is a count of looks. The directory is mktemp's, checked, and removed.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
probe=${NCFG_VISIT_PROBE:-$repo/gui/tests/visit/build/live_visit}
[ -x "$probe" ] || { echo "gui_visit.sh: skipping: live_visit is not built (Qt 6)"; exit 0; }
T=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-guiv.XXXXXX")
case "$T" in */ncfg-guiv.?*) ;; *) echo "gui_visit.sh: odd scratch $T" >&2; exit 1;; esac
daemon=
finish() {
	if [ -n "$daemon" ]; then kill -TERM "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi
	rm -rf "$T"
}
trap finish EXIT
mkdir -p "$T/store" "$T/run" "$T/conf" "$T/home" "$T/xdg" "$T/none"
chmod 700 "$T/store" "$T/home" "$T/xdg"
printf 'global {\n\tremote {\n\t\tvisitors = "view"\n\t}\n}\n' > "$T/conf/netcfgd.conf"
ip link set lo up
ip addr add 192.0.2.7/24 dev lo
ip route add default dev lo
timeout -k 2 170 "$build/netcfgd" --run-dir "$T/run" --config-dir "$T/conf" --no-apply-on-start \
	--fuzznet-dir "$T/store" --fuzznet-arg --no-log-file > "$T/log" 2>&1 &
daemon=$!
n=0
until [ -S "$T/run/fuzznet.sock" ] || [ $n -gt 40 ]; do sleep 0.5; n=$((n + 1)); done
sleep 1
"$build/ncfg" visitor let al --run-dir "$T/run" --config-dir "$T/conf" > "$T/let"
NCFG_VISIT_CODE=$(sed -n 's/^code  *//p' "$T/let")
NCFG_VISIT_PASSWORD=$(sed -n 's/^password  *//p' "$T/let")
export NCFG_VISIT_CODE NCFG_VISIT_PASSWORD
# The window's own machine is one where no netcfgd runs: `none` holds no socket.
window() {
	env "$@" HOME="$T/home" XDG_RUNTIME_DIR="$T/xdg" NCFG_RUN_DIR="$T/none" NCFG_VISIT_RUN="$T/run" \
		PATH="$build:$PATH" QT_QPA_PLATFORM=offscreen timeout -k 2 70 "$probe" > "$T/said" 2>&1 ||
		{ grep -v propagateSizeHints "$T/said"; tail -15 "$T/log"; exit 1; }
	grep -v propagateSizeHints "$T/said"
}
window
# Closed, the window has said goodbye: the other machine is not left to wait.
"$build/ncfg" visitor --run-dir "$T/run" --config-dir "$T/conf" > "$T/after"
grep -q '^al  *view  *-$' "$T/after" || { echo "gui_visit.sh: still logged in:" >&2; cat "$T/after" >&2; exit 1; }
echo "closing the window logs out                                          ok"
# A second window, another day: by the password alone, and put out by the owner.
window NCFG_VISIT_AGAIN=1

# ---- an admin lets them in from the window (10.1077) ----
# A machine shut to everybody, which has to be opened on the way: it starts over for
# the port, and what came of it is asked of the one that comes back.
let_in=${NCFG_LET_IN_PROBE:-$repo/gui/tests/visit/build/let-in/let_in}
[ -x "$let_in" ] || { echo "gui_visit.sh: skipping the owner's end: let_in is not built"; exit 0; }
kill -TERM "$daemon"
wait "$daemon" 2>/dev/null || true
daemon=
mkdir -p "$T/run2" "$T/conf2" "$T/store2" "$T/home2" "$T/xdg2"
chmod 700 "$T/store2" "$T/home2" "$T/xdg2"
: > "$T/conf2/netcfgd.conf"
timeout -k 2 170 "$build/netcfgd" --run-dir "$T/run2" --config-dir "$T/conf2" --no-apply-on-start \
	--fuzznet-dir "$T/store2" --fuzznet-arg --no-log-file > "$T/log" 2>&1 &
daemon=$!
n=0
until [ -S "$T/run2/fuzznet.sock" ] || [ $n -gt 40 ]; do sleep 0.5; n=$((n + 1)); done
sleep 1
owner() { "$build/ncfg" "$@" --run-dir "$T/run2" --config-dir "$T/conf2"; }
from_window() {
	NCFG_RUN_DIR="$T/run2" HOME="$T/home2" XDG_RUNTIME_DIR="$T/xdg2" QT_QPA_PLATFORM=offscreen \
		timeout -k 2 70 "$let_in" "$@" 2>"$T/why"
}
say() { if [ "$1" -eq 0 ]; then printf '%-68s ok\n' "$2"; else printf '%-68s FAILED\n' "$2"; cat "$T/given" "$T/why"; tail -25 "$T/log"; exit 1; fi; }
rc=0; from_window al > "$T/given" || rc=$?
say $rc "an admin lets somebody in from the window"
rc=0; grep -q 'visitors = "view"' "$T"/conf2/conf.d/*.conf || rc=1
say $rc "  which opens the machine to them, to view"
rc=0; owner visitor > "$T/rows"; grep -q '^al  *view ' "$T/rows" || rc=1
say $rc "  and grants them no more"
rc=0; ! ls "$T"/run2/visitor-let.* > /dev/null 2>&1 || rc=1
say $rc "  and leaves the password in no file"
rc=0; ! grep -qF "$(sed -n 's/^password: //p' "$T/given")" "$T/log" || rc=1
say $rc "  nor in the log"
NCFG_VISIT_CODE=$(sed -n 's/^code: //p' "$T/given")
NCFG_VISIT_PASSWORD=$(sed -n 's/^password: //p' "$T/given")
owner visitor let boss laptop > /dev/null
rc=0; from_window boss refused > "$T/given" || rc=$?
grep -q 'only root changes' "$T/given" || rc=1
owner visitor > "$T/rows"; grep -q '^boss  *laptop ' "$T/rows" || rc=1
say $rc "one who may do more is root's, and keeps what they have"
rc=0; from_window 'al;reboot' refused > "$T/given" || rc=$?
grep -q 'letters, digits' "$T/given" || rc=1
say $rc "what is no name is refused"
mkdir -p "$T/home3" "$T/xdg3"
chmod 700 "$T/home3" "$T/xdg3"
env HOME="$T/home3" XDG_RUNTIME_DIR="$T/xdg3" NCFG_RUN_DIR="$T/none" NCFG_VISIT_RUN="$T/run2" \
	PATH="$build:$PATH" QT_QPA_PLATFORM=offscreen timeout -k 2 70 "$probe" > "$T/said" 2>&1 ||
	{ grep -v propagateSizeHints "$T/said"; tail -15 "$T/log"; exit 1; }
echo "and what was given gets them in                                      ok"
