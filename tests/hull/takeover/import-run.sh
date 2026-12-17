#!/bin/sh
# The firewall import rig, both halves: import-warm.conf, the machine kept as an
# image, and import-cold.conf on it. Run as `make hull-firewall-import`.
#
# HOW IT STOPS: the machines leave on verdict/stop, each wait here is bounded,
# and `hull run` is under a timeout of its own.
set -u
HULL=$1
here=tests/hull/takeover
v=$here/verdict
[ -d "$v" ] || { echo "import: run this from the repository's root"; exit 1; }
if "$HULL" ps 2>/dev/null | grep -qE '^(imported|router|nas) .* running'; then
	echo "import: a machine of this rig's names runs already"
	exit 1
fi
trap 'touch "${v:?}/stop"' EXIT INT TERM
bad=0
half() { # $1 warm or cold
	for mark in nas stop nas-A-ready nas-B-ready nas-C-ready router-A-done router-B-done router-C-done; do
		rm -f "${v:?}/${mark:?}"
	done
	timeout -k 30 1500 "$HULL" run -f "$here/import-$1.conf" > "$v/import-$1.log" 2>&1 &
	machines=$!
	n=0
	while ! grep -q '^VERDICT' "$v/nas" 2>/dev/null && [ -d "/proc/$machines" ] && [ "$n" -lt 1400 ]; do
		sleep 1
		n=$((n + 1))
	done
	sed "s/^/import: $1: /" "$v/nas" 2>/dev/null
	grep -q '^VERDICT ok' "$v/nas" 2>/dev/null || { echo "import: $1: not ok"; bad=1; }
}
half warm
if [ "$bad" = 0 ]; then
	timeout 180 "$HULL" commit imported netcfgd/import-after > "$v/import-commit.log" 2>&1 ||
		{ cat "$v/import-commit.log"; bad=1; }
fi
touch "$v/stop"
wait "$machines"
if [ "$bad" = 0 ]; then
	half cold
	touch "$v/stop"
	wait "$machines"
fi
exit "$bad"
