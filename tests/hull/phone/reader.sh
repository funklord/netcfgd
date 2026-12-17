#!/bin/sh
# The window on a phone with a screen reader (project.md 10.1068). Run from
# the repository's root:
#
#     sh tests/hull/phone/reader.sh HULL APK
#
# Qt aborts a Widgets program on Android that makes a second window while an
# accessibility service runs, so with TalkBack on, each dialog and each
# drop-down list ended the app. Here TalkBack is switched on, a phone paired
# with a netcfgd (common.sh) is started, and a dialog and a list are opened as
# somebody using it opens them: one touch to hear what is there, and two quick
# ones to press it. The app has to be the same process after each, with the
# dialog on it, and Back has to close that and nothing else.
#
# With PHONE_SHOT=DIR it keeps a picture of each step, and with
# PHONE_HOLD=SECONDS it then leaves the phone up that long, at most an hour.
#
# HOW IT STOPS: common.sh's bounds, and a fixed run of touches and sleeps.
set -u
rig=reader.sh
. tests/hull/phone/common.sh

pair_by_code
# The host has the phone before the phone has written that down: stopped at
# once, it came back on the pairing screen.
sleep 12
on_phone am force-stop "$app"

reader=com.google.android.marvin.talkback
on_phone pm list packages | grep -q "$reader" || { echo "$rig: this phone has no TalkBack"; exit 1; }
on_phone pm grant "$reader" android.permission.POST_NOTIFICATIONS > /dev/null 2>&1
on_phone settings put secure enabled_accessibility_services "$reader/$reader.TalkBackService"
on_phone settings put secure accessibility_enabled 1
sleep 6
# Its welcome, where it shows one, and then the launcher.
on_phone input keyevent 4
sleep 2
on_phone input keyevent 3
sleep 1
app_up
sleep 6

failed=0
check() { # $1 what, $2 got, $3 wanted
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1: $2, not $3"
		failed=1
	fi
}
picture() {
	[ -n "${PHONE_SHOT:-}" ] || return 0
	on_phone screencap -p /sdcard/reader.png
	"$adb" -s "$serial" pull /sdcard/reader.png "$PHONE_SHOT/reader-$1.png" > /dev/null 2>&1
}
# The touchscreen itself, found by name: what `input tap` sends goes past the
# reader to the app. Held a while a touch is heard; two quick ones press what
# was heard, each in one write, as over a tenth of a second is no tap.
screen=$(on_phone getevent -pl 2>/dev/null | awk '/^add device/ { at = $NF } /multi_touch_1"/ { print at }' | tr -d '\r')
[ -n "$screen" ] || { echo "$rig: this phone has no touchscreen to write to"; exit 1; }
press() { # X Y
	python3 -I "$here/finger.py" "$1" "$2" down > "$work/down"
	python3 -I "$here/finger.py" "$1" "$2" up > "$work/up"
	cat "$work/down" "$work/up" > "$work/touch"
	for part in down up touch; do
		"$adb" -s "$serial" push "$work/$part" "/data/local/tmp/$part" > /dev/null 2>&1
	done
	on_phone "cd /data/local/tmp; cat down > $screen; sleep 0.6; cat up > $screen; sleep 2
		cat touch > $screen; sleep 0.05; cat touch > $screen"
	sleep 4
}
# Qt answers no reader once it counts no surface, and says so for each question. One or
# two may come in the moment a dialog closes, which qtkit's guard mends a third of a
# second later: so a finger is put where the last one was, and what it asks is counted.
unanswered() {
	"$adb" -s "$serial" logcat -d | grep -c 'accessibility call in object context, no valid surface'
}
answers() {
	before=$(unanswered)
	on_phone "cd /data/local/tmp; cat down > $screen; sleep 0.6; cat up > $screen; sleep 2"
	check "$1" "$(($(unanswered) - before))" 0
}
# How much of the screen below its first lines is not as it was at the last
# look, in per cent: that the app lives says nothing where nothing opened.
look() {
	"$adb" -s "$serial" exec-out screencap > "$work/now.raw"
	[ -f "$work/last.raw" ] && python3 -I -c '
import sys
was, now = (open(name, "rb").read()[16:] for name in sys.argv[1:])
was, now = was[1080 * 4 * 400:], now[1080 * 4 * 400:]
at = range(0, min(len(was), len(now)) - 3, 4 * 97)
print(100 * sum(was[i:i + 3] != now[i:i + 3] for i in at) // max(len(at), 1))
' "$work/last.raw" "$work/now.raw"
	mv "$work/now.raw" "$work/last.raw"
}
moved() { # $1 what, $2 the least per cent
	changed=$(look)
	check "$1" "$([ "${changed:-0}" -ge "$2" ] && echo changed || echo "${changed:-0} per cent changed")" changed
}
was=$(on_phone pidof "$app")
check "the app is up, with TalkBack running" "$([ -n "$was" ] && echo yes)" yes
picture start
look > /dev/null

# "new group..." and the list beside "show", at hull.conf's size.
press 154 1660
check "a dialog opens and the app is still there" "$(on_phone pidof "$app")" "$was"
moved "  and shows it" 5
picture dialog
on_phone input keyevent 4
sleep 3
check "  Back closes it and not the app" "$(on_phone dumpsys window | grep -m1 mCurrentFocus | grep -c "$app")" 1
moved "  and shows the window again" 5
answers "  and the reader is still answered"
picture back
press 315 1580
check "a drop-down list opens and the app is still there" "$(on_phone pidof "$app")" "$was"
moved "  and shows it" 20
picture list
# "loopback", which leaves one link in the table.
press 540 1440
check "  a row of it is pressed" "$(on_phone pidof "$app")" "$was"
moved "  and the window is back" 20
picture chosen
answers "  and the reader is still answered"
# A window's surface not made is what ends it. A query turned away while one is made
# says nearly the same, and is only asked again.
"$adb" -s "$serial" logcat -d > "$work/logcat"
check "Qt did not stop itself" "$(grep -c "protector for 'QAndroidPlatform" "$work/logcat")" 0
grep -B3 -A3 "protector for 'QAndroidPlatform" "$work/logcat" | cut -c1-200 | sed 's/^/     /'
if [ -n "${PHONE_HOLD:-}" ]; then
	echo "     holding the phone at $serial for $PHONE_HOLD s"
	sleep "$(( PHONE_HOLD < 3600 ? PHONE_HOLD : 3600 ))"
fi
exit "$failed"
