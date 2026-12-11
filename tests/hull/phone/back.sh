#!/bin/sh
# Back pressed while the window on a phone is starting (project.md 10.980,
# 10.989). Run from the repository's root:
#
#     sh tests/hull/phone/back.sh HULL APK [TRIES]
#
# With PHONE_SHOT=FILE it ends with a picture of the window, paired, and with
# PHONE_HOLD=SECONDS it then leaves the phone up that long, at most an hour.
#
# Qt hands Back over from Android's main thread and waits there for its own
# thread to take it. At start its own thread is showing the window and
# waiting for the window's surface, which only Android's main thread can
# give: so each waits for the other, for good, and Android offers to close
# the app. 10.980 takes Back from Qt and queues it instead. Measured here
# before that: 15 of 24 starts froze.
#
# A hull phone (hull.conf) is paired with a netcfgd serving a fuzznet node
# in a network namespace of its own (host.sh), through relay.py. Then TRIES
# times: the app is stopped, started cold, and sent Back at a random moment
# in its first four seconds; a key a second and a half later, and an app
# still not answering after six more is a freeze. Any freeze fails the run.
#
# HOW IT STOPS: `hull run` and the host are under `timeout 3600` and killed
# in the trap, the relay ends with the host; every wait is a count of looks,
# and each try is a fixed run of sleeps.
set -u
HULL=$1 APK=$2 TRIES=${3:-24}
here=tests/hull/phone
[ -f "$here/hull.conf" ] || { echo "back.sh: run this from the repository's root"; exit 1; }
[ -f "$APK" ] || { echo "back.sh: no APK at $APK (make -C gui android ANDROID_ABI=x86_64)"; exit 1; }
[ -x c/netcfgd ] || { echo "back.sh: no c/netcfgd (make -C c)"; exit 1; }
adb=$(command -v adb || echo "$HOME/Android/Sdk/platform-tools/adb")
[ -x "$adb" ] || { echo "back.sh: no adb"; exit 1; }
if "$HULL" ps 2>/dev/null | grep -qE '^phone .* running'; then
	echo "back.sh: a phone from this rig is running already"
	exit 1
fi
app=se.vibes.netcfgd
activity=$app/org.qtproject.qt.android.bindings.QtActivity

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-phone.XXXXXX") || exit 1
phone= host= relay= keep=
cleanup() {
	[ -n "$relay" ] && kill "$relay" 2>/dev/null
	[ -n "$host" ] && pkill -P "$host" 2>/dev/null
	[ -n "$host" ] && kill "$host" 2>/dev/null
	[ -n "$phone" ] && kill "$phone" 2>/dev/null
	wait 2>/dev/null
	[ -n "$keep" ] || rm -rf "${work:?}"
}
trap cleanup EXIT INT TERM

# ---- the phone ----
timeout -k 30 3600 "$HULL" run -f "$here/hull.conf" > "$work/hull.log" 2>&1 &
phone=$!
address=
looks=0
while [ -z "$address" ] && [ "$looks" -lt 120 ]; do
	sleep 5
	looks=$((looks + 1))
	address=$("$HULL" ps 2>/dev/null | awk '$1 == "phone" && /running/ { print $2 }')
done
[ -n "$address" ] || { echo "back.sh: the phone did not start"; cat "$work/hull.log"; exit 1; }
serial=$address:5555
looks=0
until [ "$("$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do
	[ "$looks" -lt 60 ] || { echo "back.sh: the phone at $serial did not boot"; exit 1; }
	"$adb" connect "$serial" > /dev/null 2>&1
	sleep 5
	looks=$((looks + 1))
done
# Root for sendevent, which reaches the keyboard as a key does.
"$adb" -s "$serial" root > /dev/null 2>&1
sleep 3
"$adb" connect "$serial" > /dev/null 2>&1
"$adb" -s "$serial" install -r -d "$APK" > "$work/install.log" 2>&1 ||
	{ echo "back.sh: the APK did not install"; cat "$work/install.log"; exit 1; }
on_phone() { "$adb" -s "$serial" shell "$@"; }

# ---- the host ----
port=$((34000 + $$ % 400))
unshare -rn sh "$here/host.sh" "$work" "$port" &
host=$!
looks=0
until [ -s "$work/invite.out" ] || [ "$looks" -gt 60 ]; do
	sleep 0.5
	looks=$((looks + 1))
done
code=$(sed -n 's/^ok //p' "$work/invite.out")
[ -n "$code" ] || { echo "back.sh: the host made no invite"; cat "$work/invite.out" "$work/daemon.log"; exit 1; }
python3 -I "$here/relay.py" "$host" "$port" 3600 > "$work/relay.log" 2>&1 &
relay=$!

# ---- paired, by typing the code ----
on_phone am start -n "$activity" > /dev/null 2>&1
looks=0
until on_phone dumpsys window | grep -m1 mCurrentFocus | grep -q "$app"; do
	[ "$looks" -lt 30 ] || { echo "back.sh: the app did not come up"; exit 1; }
	sleep 2
	looks=$((looks + 1))
done
# Its first screen a moment after its window, on a loaded machine longer.
sleep 8
paired() {
	[ "$(python3 -I "$here/ask.py" "$(cat "$work/socket")" "get invite")" = "ok 0" ]
}
# A finger's tap on the field and on "Use this code", whose places are the
# pairing screen's at hull.conf's size. `input text` drops the end of a
# long string, so the code goes in thirty characters at a time; a tap that
# came too soon is tried again, the field emptied first.
attempt=0
until paired; do
	[ "$attempt" -lt 3 ] || {
		on_phone screencap -p /sdcard/back-pair.png
		"$adb" -s "$serial" pull /sdcard/back-pair.png "$work/pair.png" > /dev/null 2>&1
		keep=1
		echo "back.sh: the phone did not pair; what it showed: $work/pair.png"
		exit 1
	}
	attempt=$((attempt + 1))
	on_phone input swipe 540 560 540 560 90
	sleep 1
	on_phone input keyevent 123
	on_phone input keyevent $(printf '67 %.0s' $(seq 1 160))
	at=0
	while [ "$at" -lt "${#code}" ]; do
		on_phone input text "$(printf '%s' "$code" | cut -c$((at + 1))-$((at + 30)))"
		at=$((at + 30))
	done
	on_phone input keyevent 111
	sleep 1
	on_phone input swipe 540 640 540 640 90
	looks=0
	until paired || [ "$looks" -ge 15 ]; do
		sleep 2
		looks=$((looks + 1))
	done
done
echo "ok   the phone paired with the host"

# ---- Back at start ----
cat > "$work/cold.sh" <<'PHONE'
am start -n se.vibes.netcfgd/org.qtproject.qt.android.bindings.QtActivity > /dev/null 2>&1
sleep $1
sendevent /dev/input/event1 1 158 1; sendevent /dev/input/event1 0 0 0
sendevent /dev/input/event1 1 158 0; sendevent /dev/input/event1 0 0 0
PHONE
"$adb" -s "$serial" push "$work/cold.sh" /data/local/tmp/cold.sh > /dev/null 2>&1
frozen=0 left=0 stayed=0 try=0
while [ "$try" -lt "$TRIES" ]; do
	try=$((try + 1))
	# From the kernel: awk seeded with the try's number drew from a narrow
	# band, as near seeds do.
	draw=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
	delay=$(awk -v draw="$draw" 'BEGIN { printf "%.2f", 0.5 + draw / 65535 * 3.5 }')
	on_phone am force-stop "$app"
	sleep 1
	on_phone sh /data/local/tmp/cold.sh "$delay"
	sleep 1.5
	on_phone input keyevent 59
	sleep 6.5
	case "$(on_phone dumpsys window | grep -m1 mCurrentFocus)" in
	*"Not Responding"*) frozen=$((frozen + 1)); said=frozen ;;
	*"$app"*) stayed=$((stayed + 1)); said=stayed ;;
	*) left=$((left + 1)); said=left ;;
	esac
	echo "     try $try, Back $delay s after the start: $said"
done
on_phone am force-stop "$app"
# The window as the phone shows it, paired, where PHONE_SHOT names a file.
if [ -n "${PHONE_SHOT:-}" ]; then
	on_phone am start -n "$activity" > /dev/null 2>&1
	sleep 12
	on_phone screencap -p /sdcard/back-window.png
	"$adb" -s "$serial" pull /sdcard/back-window.png "$PHONE_SHOT" > /dev/null 2>&1
	on_phone am force-stop "$app"
fi
# And the phone left up, paired, for a person or a session to look at, where
# PHONE_HOLD names how many seconds (at most an hour).
if [ -n "${PHONE_HOLD:-}" ]; then
	echo "     holding the phone at $serial for $PHONE_HOLD s"
	sleep "$(( PHONE_HOLD < 3600 ? PHONE_HOLD : 3600 ))"
fi
echo
if [ "$frozen" -eq 0 ]; then
	echo "ok   no start froze on Back ($TRIES tries: $left left, $stayed stayed)"
else
	echo "FAIL $frozen of $TRIES starts froze on Back"
	exit 1
fi
