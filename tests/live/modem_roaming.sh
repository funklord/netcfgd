#!/bin/sh
# Mobile data on another operator's network (project.md 10.1197), by the three
# modem helpers against modems that are not there.
#
#     sh tests/live/modem_roaming.sh
#
# No root and no hardware. What must hold: with nothing said, a roaming modem is
# used and the report says that it roams; with `roaming = false` published it
# carries nothing, says why, and is used again once it is on its own network;
# and a connection that stands when the modem comes to another network is ended.
set -eu

repo=$(cd "$(dirname "$0")/../.." && pwd)

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "modem_roaming.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "modem_roaming.sh: skipping: $1"
	exit 0
}
command -v python3 >/dev/null 2>&1 || skip "python3 is not installed"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-modem-roaming.XXXXXX")
modem=
watcher=
cleanup() {
	status=$?
	set +e
	for one in $watcher $modem; do
		kill "$one" 2>/dev/null
		wait "$one" 2>/dev/null
	done
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

export NCFG_RUN_DIR="$work/run"
export MBIMCLI="$repo/tests/live/fake_mbimcli.sh"
export UMBIM="$repo/tests/live/fake_umbim.sh"
export FAKE_MBIMCLI_LOG="$work/asked"
export FAKE_UMBIM_LOG="$work/asked"
export FAKE_ROAMING_WHILE="$work/abroad"
published="$NCFG_RUN_DIR/modem/wwan0"
said="$NCFG_RUN_DIR/reported.d/wwan0/modem-roaming"
mkdir -p "$NCFG_RUN_DIR/modem"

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

roaming() { sed -n 's/^roaming=//p' "$said" 2>/dev/null || true; }
# What the modem was asked that would carry data: 0 or more.
connects() { grep -c -- "$dials" "$work/asked" 2>/dev/null || true; }
addresses() { grep -c '^address=' "$NCFG_RUN_DIR/reported/wwan0" 2>/dev/null || true; }
# Up to 15 s for a look of `monitor`, which is once a second here.
until_says() {
	tries=0
	while [ "$(roaming)" != "$1" ] && [ "$tries" -lt 75 ]; do
		sleep 0.2
		tries=$((tries + 1))
	done
	roaming
}
until_connects() {
	tries=0
	while [ "$(connects)" -lt "$1" ] && [ "$tries" -lt 75 ]; do
		sleep 0.2
		tries=$((tries + 1))
	done
	connects
}

for kind in mbim umbim; do
	helper="$repo/helper/netcfgd-modem-$kind"
	if [ "$kind" = mbim ]; then dials='--connect='; else dials='-d /dev/cdc-wdm0 connect'; fi
	rm -rf "$NCFG_RUN_DIR/reported" "$NCFG_RUN_DIR/reported.d"
	: > "$work/asked"
	printf 'apn=internet\n' > "$published"

	rm -f "$FAKE_ROAMING_WHILE"
	sh "$helper" connect -d /dev/cdc-wdm0 -i wwan0 > "$work/out" 2>&1 || true
	check "$kind: at home nothing is said of roaming" "$(roaming)" ""
	: > "$FAKE_ROAMING_WHILE"
	sh "$helper" connect -d /dev/cdc-wdm0 -i wwan0 > "$work/out" 2>&1 || true
	check "$kind: with nothing configured a roaming modem is used, and said to roam" \
		"$(connects) $(roaming)" "2 yes"

	printf 'apn=internet\nroaming=no\n' > "$published"
	: > "$work/asked"
	status=0
	sh "$helper" connect -d /dev/cdc-wdm0 -i wwan0 > "$work/out" 2>&1 || status=$?
	check "$kind: with roaming refused it is not connected" \
		"$(connects) $(roaming) $(addresses) $status" "0 held 0 3"
	check "$kind:   and the configuration is named" \
		"$(grep -c 'roaming = false' "$work/out")" "1"

	: > "$work/asked"
	sh "$helper" monitor -d /dev/cdc-wdm0 -i wwan0 -n 1 > "$work/out" 2>&1 &
	watcher=$!
	sleep 2
	check "$kind: the monitor waits, and dials nothing" \
		"$(connects) $([ -d /proc/$watcher ] && echo waiting)" "0 waiting"
	rm -f "$FAKE_ROAMING_WHILE"
	check "$kind:   and connects on its own network" "$(until_connects 1) $(until_says "")" "1 "
	: > "$work/asked"
	: > "$FAKE_ROAMING_WHILE"
	check "$kind: a connection is ended when the modem comes to another network" \
		"$(until_says held) $(addresses) $(grep -c disconnect "$work/asked")" "held 0 1"
	status=0
	wait "$watcher" || status=$?
	watcher=
	check "$kind:   and the monitor ends, for its supervisor to start" "$status" "1"
done

# The AT helper, whose module dials for itself as it registers.
helper="$repo/helper/netcfgd-modem-at"
start_modem() {
	rm -f "$work/pty"
	python3 "$repo/tests/live/fake_at_modem.py" --print-path \
		--roaming-while "$FAKE_ROAMING_WHILE" "$@" > "$work/pty" 2>"$work/pty.err" &
	modem=$!
	tries=0
	while [ ! -s "$work/pty" ]; do
		tries=$((tries + 1))
		[ "$tries" -le 100 ] || { echo "modem_roaming.sh: the fake never started" >&2; exit 1; }
		sleep 0.1
	done
	port=$(cat "$work/pty")
}
stop_modem() {
	kill "$modem" 2>/dev/null || true
	wait "$modem" 2>/dev/null || true
	modem=
}
context() {
	sh "$helper" status -p "$port" 2>/dev/null | sed -n 's/^+CGATT: //p'
}

rm -rf "$NCFG_RUN_DIR/reported.d"
printf 'apn=internet\n' > "$published"
: > "$FAKE_ROAMING_WHILE"
start_modem
sh "$helper" attach -p "$port" -i wwan0 > "$work/out" 2>&1 || true
check "at: with nothing configured a roaming modem is used, and said to roam" \
	"$(grep -c 'attached on internet' "$work/out") $(roaming)" "1 yes"
printf 'apn=internet\nroaming=no\n' > "$published"
status=0
sh "$helper" attach -p "$port" -i wwan0 > "$work/out" 2>&1 || status=$?
check "at: with roaming refused the context it dialled is taken down" \
	"$(context) $(roaming) $status" "0 held 3"
stop_modem

start_modem --keeps-context
status=0
sh "$helper" attach -p "$port" -i wwan0 > "$work/out" 2>&1 || status=$?
check "at: a module that keeps its last context is detached" \
	"$(context) $(roaming) $status" "0 held 3"
stop_modem

rm -f "$FAKE_ROAMING_WHILE"
start_modem
sh "$helper" monitor -p "$port" -i wwan0 -n 1 > "$work/out" 2>&1 &
watcher=$!
tries=0
while ! grep -q 'attached on internet' "$work/out" && [ "$tries" -lt 75 ]; do
	sleep 0.2
	tries=$((tries + 1))
done
check "at: at home it attaches, and says nothing of roaming" \
	"$(grep -c 'attached on internet' "$work/out") $(until_says "")" "1 "
: > "$FAKE_ROAMING_WHILE"
check "at: the monitor ends it on another network, and goes on watching" \
	"$(until_says held) $([ -d /proc/$watcher ] && echo waiting)" "held waiting"
kill "$watcher" 2>/dev/null || true
wait "$watcher" 2>/dev/null || true
watcher=
stop_modem

echo
if [ "$failures" -eq 0 ]; then
	echo "modem_roaming.sh: all checks passed"
else
	echo "modem_roaming.sh: $failures failed"
	exit 1
fi
