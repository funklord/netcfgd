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
