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
rig=back.sh TRIES=${3:-24}
. tests/hull/phone/common.sh

# ---- paired, by typing the code ----
app_up
paired() {
	[ "$(python3 -I "$here/ask.py" "$(cat "$work/socket")" "get invite")" = "ok 0" ]
}
# A finger's tap on the field and on "Use this code", whose places are the
# pairing screen's at hull.conf's size. A tap that came too soon is tried
# again, the field emptied first.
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
	type_in "$code"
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
