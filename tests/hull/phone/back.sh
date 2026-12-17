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

pair_by_code

# ---- Back at start ----
cat > "$work/cold.sh" <<'PHONE'
am start -n se.vibes.netcfgd/org.qtproject.qt.android.bindings.QtActivity > /dev/null 2>&1
sleep $1
sendevent /dev/input/event1 1 158 1; sendevent /dev/input/event1 0 0 0
sendevent /dev/input/event1 1 158 0; sendevent /dev/input/event1 0 0 0
PHONE
"$adb" -s "$serial" push "$work/cold.sh" /data/local/tmp/cold.sh > /dev/null 2>&1
# The traces Android writes of an app that does not answer are root's.
"$adb" -s "$serial" root > /dev/null 2>&1
sleep 3
"$adb" connect "$serial" > /dev/null 2>&1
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
	focus=$(on_phone dumpsys window | grep -m1 mCurrentFocus)
	case "$focus" in
	*"Not Responding: $app"*)
		frozen=$((frozen + 1)); said=frozen
		# Where its two threads stood: waiting for each other, or only slow.
		on_phone 'f=$(ls -t /data/anr/anr_* | head -n 1); grep -E "^(Load:|CPU usage)" $f | head -n 2
			for who in "\"main\"" "\"qtMainLoopThread\""; do grep -m1 -A 45 "^$who" $f |
			grep -E "^\"|^  (at|native:)" | head -n 18; done' > "$work/frozen.$try" 2>&1 ;;
	# On a starved phone it is Android's own Messages, and says nothing of ours.
	*"Not Responding"*)
		other=$(printf '%s' "$focus" | sed 's/.*Not Responding: \([A-Za-z0-9_.]*\).*/\1/')
		on_phone am force-stop "$other"
		said="not seen, for $other" ;;
	*"$app"*) stayed=$((stayed + 1)); said=stayed ;;
	*) left=$((left + 1)); said=left ;;
	esac
	echo "     try $try, Back $delay s after the start: $said"
	[ ! -s "$work/frozen.$try" ] || cut -c1-170 "$work/frozen.$try" | sed 's/^/          /'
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
if [ "$((left + stayed))" -lt "$((TRIES / 2))" ] && [ "$frozen" -eq 0 ]; then
	echo "FAIL only $((left + stayed)) of $TRIES starts could be seen"
	exit 1
elif [ "$frozen" -eq 0 ]; then
	echo "ok   no start froze on Back ($TRIES tries: $left left, $stayed stayed)"
else
	echo "FAIL $frozen of $TRIES starts froze on Back"
	exit 1
fi
