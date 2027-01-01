# What back.sh and visit.sh share, sourced from the repository's root with HULL and
# APK as $1 and $2 and `rig` naming the script: a hull phone with the app on it, a
# netcfgd in a network namespace of its own (host.sh) that it reaches through
# relay.py, and the app in front. Leaves `on_phone`, `code` (an invite), `work`.
#
# HOW IT STOPS: `hull run` and the host are under `timeout 3600` and killed in the
# trap, the relay ends with the host; every wait is a count of looks.
set -u
HULL=$1 APK=$2
here=tests/hull/phone
[ -f "$here/hull.conf" ] || { echo "$rig: run this from the repository's root"; exit 1; }
[ -f "$APK" ] || { echo "$rig: no APK at $APK (make -C gui android ANDROID_ABI=x86_64)"; exit 1; }
[ -x c/netcfgd ] || { echo "$rig: no c/netcfgd (make -C c)"; exit 1; }
adb=$(command -v adb || echo "$HOME/Android/Sdk/platform-tools/adb")
[ -x "$adb" ] || { echo "$rig: no adb"; exit 1; }
# hull names a machine after its directory, so the name says which checkout it is
# for: two worktrees running a rig at once each reach their own phone.
name=netcfgd-phone-$(pwd -P | cksum | cut -c1-8)
if "$HULL" ps 2>/dev/null | grep -qE "^$name .* running"; then
	echo "$rig: a phone from this checkout's rig ($name) is running already"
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
trap cleanup EXIT
# Stopped, it ends: a trap that only cleaned up let the script go on with no work
# directory and no phone, its loops asking a phone that was gone.
trap 'exit 1' HUP INT PIPE TERM

# ---- the phone ----
mkdir "$work/$name"
cp "$here/hull.conf" "$work/$name/hull.conf"
timeout -k 30 3600 "$HULL" run -f "$work/$name/hull.conf" > "$work/hull.log" 2>&1 &
phone=$!
address=
looks=0
while [ -z "$address" ] && [ "$looks" -lt 120 ]; do
	sleep 5
	looks=$((looks + 1))
	address=$("$HULL" ps 2>/dev/null | awk -v name="$name" '$1 == name && /running/ { print $2 }')
done
[ -n "$address" ] || { echo "$rig: the phone did not start"; cat "$work/hull.log"; exit 1; }
serial=$address:5555
looks=0
until [ "$("$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do
	[ "$looks" -lt 60 ] || { echo "$rig: the phone at $serial did not boot"; exit 1; }
	"$adb" connect "$serial" > /dev/null 2>&1
	sleep 5
	looks=$((looks + 1))
done
# Root for sendevent, which reaches the keyboard as a key does.
"$adb" -s "$serial" root > /dev/null 2>&1
sleep 3
"$adb" connect "$serial" > /dev/null 2>&1
"$adb" -s "$serial" install -r -d "$APK" > "$work/install.log" 2>&1 ||
	{ echo "$rig: the APK did not install"; cat "$work/install.log"; exit 1; }
on_phone() { "$adb" -s "$serial" shell "$@"; }
# On a loaded host the image's own Bluetooth stops, and Android says so over the app.
on_phone settings put global hide_error_dialogs 1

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
[ -n "$code" ] || { echo "$rig: the host made no invite"; cat "$work/invite.out" "$work/daemon.log"; exit 1; }
python3 -I "$here/relay.py" "$host" "$port" 3600 > "$work/relay.log" 2>&1 &
relay=$!

# ---- the app ----
# Another program's "isn't responding" lies over the screen on a starved phone:
# it is ended, or where it is the system's own, its dialog closed.
clear_over() {
	over=$(on_phone dumpsys window | sed -n 's/.*mCurrentFocus.*Not Responding: \([A-Za-z0-9_.]*\).*/\1/p' | head -n 1)
	case "$over" in
	"" | "$app") ;;
	com.android.systemui) on_phone am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS > /dev/null 2>&1 ;;
	*) on_phone am force-stop "$over" ;;
	esac
}
app_up() {
	on_phone am start -n "$activity" > /dev/null 2>&1
	looks=0
	until on_phone dumpsys window | grep -m1 mCurrentFocus | grep -q "$app"; do
		[ "$looks" -lt 90 ] || {
			echo "$rig: the app did not come up; in front: $(on_phone dumpsys window | grep -m1 mCurrentFocus)"
			on_phone logcat -d -b crash | grep -A30 "$app" | head -40 | cut -c1-200
			exit 1
		}
		clear_over
		sleep 2
		looks=$((looks + 1))
	done
	# Its first screen a moment after its window, on a loaded machine longer.
	sleep 8
}

# TEXT into the field in front, ten characters at a time: `input text` drops
# the end of a long string, and on a loaded machine that of one of thirty.
type_in() {
	at=0
	while [ "$at" -lt "${#1}" ]; do
		on_phone input text "$(printf '%s' "$1" | cut -c$((at + 1))-$((at + 10)))"
		at=$((at + 10))
		sleep 0.3
	done
}

# ---- paired, by typing the code ----
paired() {
	[ "$(python3 -I "$here/ask.py" "$(cat "$work/socket")" "get invite")" = "ok 0" ]
}
# A finger's tap on the field and on Join beside it, below the one for this device's name;
# their places are the
# pairing screen's at hull.conf's size (fuzznet's view, 10.1122). A tap that
# came too soon is tried again, the field emptied first.
pair_by_code() {
	app_up
	attempt=0
	until paired; do
		[ "$attempt" -lt 3 ] || {
			on_phone screencap -p /sdcard/back-pair.png
			"$adb" -s "$serial" pull /sdcard/back-pair.png "$work/pair.png" > /dev/null 2>&1
			keep=1
			echo "$rig: the phone did not pair; what it showed: $work/pair.png"
			exit 1
		}
		attempt=$((attempt + 1))
		clear_over
		on_phone input swipe 430 470 430 470 90
		sleep 1
		on_phone input keyevent 123
		on_phone input keyevent $(printf '67 %.0s' $(seq 1 200))
		type_in "$code"
		on_phone input keyevent 111
		sleep 1
		on_phone input swipe 937 470 937 470 90
		looks=0
		until paired || [ "$looks" -ge 15 ]; do
			sleep 2
			looks=$((looks + 1))
		done
	done
	echo "ok   the phone paired with the host"
}
