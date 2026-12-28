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
# dialog on it, and Back has to close that and nothing else. Before the reader
# is on, About is opened by the overflow button and by the Menu key (10.1143),
# with no menu bar of Android's, and a field is written in, which makes the
# window lower (10.1144), in a dialog headed by its title and an arrow that
# closes it (10.1145).
#
# With PHONE_SHOT=DIR it keeps a picture of each step, and with
# PHONE_HOLD=SECONDS it then leaves the phone up that long, at most an hour.
#
# HOW IT STOPS: common.sh's bounds, and a fixed run of touches and sleeps;
# each look for a place on the screen is a count of dumps.
set -u
rig=reader.sh
. tests/hull/phone/common.sh

pair_by_code
# The host has the phone before the phone has written that down: stopped at
# once, it came back on the pairing screen.
sleep 12
on_phone am force-stop "$app"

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
# The middle of what the screen names NAME (place.py; WITHIN a part of its id),
# looked for up to LOOKS times: a dump takes seconds, a window just opened may
# not have drawn it yet. Empty where it never shows.
place() { # NAME LOOKS [WITHIN]
	tries=0
	while [ "$tries" -lt "$2" ]; do
		tries=$((tries + 1))
		on_phone uiautomator dump /data/local/tmp/screen.xml > /dev/null 2>&1
		"$adb" -s "$serial" pull /data/local/tmp/screen.xml "$work/screen.xml" > /dev/null 2>&1
		at=$(python3 -I "$here/place.py" "$work/screen.xml" "$1" "${3:-}")
		[ -z "$at" ] || { echo "$at"; return 0; }
		sleep 1
	done
}
# What the window's status line says: the count once the host is read, or why not.
status_line() {
	python3 -I -c '
import sys, xml.etree.ElementTree as t
for n in t.parse(sys.argv[1]).getroot().iter("node"):
	if "QStatusBar" in (n.get("resource-id") or "") and (n.get("content-desc") or n.get("text")):
		print(n.get("content-desc") or n.get("text"))
' "$work/screen.xml" 2>/dev/null | head -n 1
}
# Whether the band of rows round Y is as it was in FILE, the window once it had
# read the host: what is pressed is then where it was found.
as_read() { # FILE Y
	"$adb" -s "$serial" exec-out screencap > "$work/band.raw"
	python3 -I -c '
import sys
was, now = (open(name, "rb").read()[16:] for name in sys.argv[1:3])
y = int(sys.argv[3])
row = 1080 * 4
was, now = was[row * (y - 30):row * (y + 30)], now[row * (y - 30):row * (y + 30)]
at = range(0, min(len(was), len(now)) - 3, 4 * 7)
same = sum(was[i:i + 3] == now[i:i + 3] for i in at)
sys.exit(0 if len(was) == len(now) and same * 100 >= 95 * len(at) else 1)
' "$1" "$work/band.raw" "$2"
}
moved() { # $1 what, $2 the least per cent
	changed=$(look)
	check "$1" "$([ "${changed:-0}" -ge "$2" ] && echo changed || echo "${changed:-0} per cent changed")" changed
}
# ---- where things are, found with no reader running ----
# `uiautomator dump` is a client of the phone's accessibility that sets every
# other aside while it reads: with TalkBack on, TalkBack is unbound for the
# dump's seconds and bound again after, and a press then is lost (seen here).
# So the places are found first, by the names Qt gives TalkBack, and with the
# reader on the window is only compared with what was seen.
app_up
# The window has read the host once it counts its links: until then the table is
# empty, the line under it missing, and the buttons stand 50 pixels higher, which
# is where a press at a fixed place missed (10.1122). The first read of a node
# just started took 6 to 12 s on an idle machine.
counted=$(place '[0-9]+ links?' 30)
[ -n "$counted" ] || {
	keep=1
	on_phone screencap -p /sdcard/reader.png
	"$adb" -s "$serial" pull /sdcard/reader.png "$work/unread.png" > /dev/null 2>&1
	echo "FAIL the window did not read the host's links; it says: $(status_line); what it showed: $work/unread.png"
	exit 1
}
group=$(place 'new group\.\.\.' 3)
shown=$(place '.*, show' 3)
[ -n "$group" ] && [ -n "$shown" ] || { echo "FAIL the window shows no \"new group...\" or no list beside \"show\""; exit 1; }
"$adb" -s "$serial" exec-out screencap > "$work/read.raw"
on_phone input tap $shown
sleep 3
# "loopback", which leaves one link in the table: the list's row, not the
# table's cell under it.
row=$(place loopback 5 qtkit_sheet)
[ -n "$row" ] || { echo "FAIL the list beside \"show\" has no row \"loopback\""; exit 1; }
on_phone am force-stop "$app"
echo "ok   the window read the host, \"new group...\" at $group, the list at $shown, its row at $row"

# ---- About, by the overflow button and by the Menu key (10.1143) ----
# The window shows no menu bar on a phone, and About was in nothing else: the
# overflow button at the toolbar's end opens the menu bar's menus as a sheet,
# and the Menu key the same sheet. About says the version and who wrote it.
version=$(sed 's/\./\\./g' VERSION)
app_up
more=$(place 'More options' 10)
check "the window has an overflow button" "$([ -n "$more" ] && echo yes)" yes
# Android's own bar for a window's menus, which Qt shows unless told not to:
# qtkit_start() tells it (10.1145), where netcfgd did. Its overflow button is
# "More options" too, so the dump is read for the bar itself.
native=$(python3 -I -c '
import sys, xml.etree.ElementTree as t
print(sum(1 for n in t.parse(sys.argv[1]).getroot().iter("node")
	if "ActionMenuView" in (n.get("class") or "") or "action_bar" in (n.get("resource-id") or "")))
' "$work/screen.xml" 2>/dev/null)
check "  and Android shows no menu bar of its own" "${native:-unread}" 0
if [ -n "$more" ]; then
	on_phone input tap $more
	sleep 3
	about=$(place 'About netcfgd' 5 qtkit_sheet)
	check "  tapped, it opens a sheet with About" "$([ -n "$about" ] && echo yes)" yes
	picture overflow
	if [ -n "$about" ]; then
		on_phone input tap $about
		sleep 3
		said=$(place "(?s).*netcfgd $version.*Copyright \(C\) 2026 .*" 5)
		check "  About says the version, $(cat VERSION), and the copyright line" "$([ -n "$said" ] && echo yes)" yes
		picture about
		on_phone input keyevent 4
		sleep 3
	fi
	on_phone input keyevent 82
	sleep 3
	check "the Menu key opens it too" "$([ -n "$(place 'About netcfgd' 5 qtkit_sheet)" ] && echo yes)" yes
	on_phone input keyevent 4
	sleep 2
fi
on_phone am force-stop "$app"

# ---- the keyboard makes the window lower (10.1144) ----
# The manifest's adjustResize: without it Qt has Android move the whole window
# for the keyboard, `adjust=pan` in the window's attributes once a field is
# written in, and for a field near the top down, under a black strip. The code
# field of "Another host..." is written in, and the dialog's OK is to stand
# above the keyboard.
app_up
another=$(place 'Another host.*' 10)
if [ -n "$another" ]; then
	on_phone input tap $another
	sleep 3
	field=$(place 'code, FZI1.*' 5)
	[ -z "$field" ] || on_phone input tap $field
	sleep 4
	sim=$(on_phone dumpsys window windows | grep -A4 "Window{[0-9a-f]* u0 $app/" |
		sed -n 's/.*sim={\([^}]*\)}.*/\1/p' | head -n 1)
	check "a field written in makes the window lower, not moved" \
		"$(printf '%s' "$sim" | grep -q 'adjust=resize' && echo resize || echo "${sim:-no window}")" resize
	ok=$(place 'OK' 5)
	keyboard=$(on_phone dumpsys window | grep -m1 -o 'type=ime frame=\[[0-9]*,[0-9]*\]' |
		sed 's/.*,\([0-9]*\)\]/\1/')
	check "  and the dialog's OK is above the keyboard" \
		"$([ -n "$ok" ] && [ -n "$keyboard" ] && [ "${ok#* }" -lt "$keyboard" ] && echo yes ||
			echo "OK at ${ok:-nowhere}, the keyboard from ${keyboard:-nowhere}")" yes
	picture keyboard
	on_phone input keyevent 4
	sleep 2
	# The dialog, a page of the window, says what it is over it and has an
	# arrow to close it by, as Android draws neither (10.1145).
	titled=$(place 'Another host.*' 5 qtkit_heading_title)
	check "  the dialog is headed by its title" "$([ -n "$titled" ] && echo yes)" yes
	arrow=$(place 'Close' 5 qtkit_heading_back)
	check "  with an arrow to close it by" "$([ -n "$arrow" ] && echo yes)" yes
	if [ -n "$arrow" ]; then
		on_phone input tap $arrow
		sleep 3
		check "  which closes it" "$([ -z "$(place 'Another host.*' 2 qtkit_heading_title)" ] && echo yes)" yes
	else
		on_phone input keyevent 4
		sleep 2
	fi
else
	check "the window has \"Another host...\"" no yes
fi
on_phone am force-stop "$app"

# ---- the same, with TalkBack ----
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
was=$(on_phone pidof "$app")
check "the app is up, with TalkBack running" "$([ -n "$was" ] && echo yes)" yes
# The host read again, "new group..." where it was found: thirty looks.
looks=0
until as_read "$work/read.raw" "${group#* }" || [ "$looks" -ge 30 ]; do
	sleep 2
	looks=$((looks + 1))
done
check "the window reads the host again" "$([ "$looks" -lt 30 ] && echo yes || echo "not in $looks looks")" yes
echo "     after $looks look(s) at \"new group...\" two seconds apart"
picture start
look > /dev/null

# "new group..." and the list beside "show".
press $group
check "a dialog opens and the app is still there" "$(on_phone pidof "$app")" "$was"
moved "  and shows it" 5
picture dialog
on_phone input keyevent 4
sleep 3
check "  Back closes it and not the app" "$(on_phone dumpsys window | grep -m1 mCurrentFocus | grep -c "$app")" 1
moved "  and shows the window again" 5
answers "  and the reader is still answered"
picture back
press $shown
check "a drop-down list opens and the app is still there" "$(on_phone pidof "$app")" "$was"
moved "  and shows it" 20
picture list
press $row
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
