#!/bin/sh
# A phone that is in no estate logging in to somebody else's netcfgd (project.md
# 10.1049), from its first screen. Run from the repository's root:
#
#     sh tests/hull/phone/visit.sh HULL APK
#
# With PHONE_SHOT=DIR it leaves there what the phone showed: the question, the
# window on that machine, and the first screen the next time.
#
# `gui/tests/phone_pair` holds the same on real nodes with a desktop's widgets.
# What only a phone has is asked here: its own keyboard, its own host program as
# the app's child, and the app stopped and started, which ends the visit.
#
# HOW IT STOPS: common.sh's bounds; every wait here is a count of looks.
set -u
rig=visit.sh
. tests/hull/phone/common.sh
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then echo "ok   $2"; else echo "FAIL $2"; failed=1; fi
}
shot() {
	[ -n "${PHONE_SHOT:-}" ] || return 0
	on_phone screencap -p /sdcard/visit.png
	"$adb" -s "$serial" pull /sdcard/visit.png "$PHONE_SHOT/$1.png" > /dev/null 2>&1
}
# How many times somebody was let in, as that machine's log has it.
came() { grep -c 'login:al is in' "$work/daemon.log"; }
until_came() {
	looks=0
	until [ "$(came)" -ge "$1" ] || [ "$looks" -ge 15 ]; do sleep 2; looks=$((looks + 1)); done
	[ "$(came)" -ge "$1" ]
}
looks=0
until grep -q '^code' "$work/let.out" 2>/dev/null || [ "$looks" -gt 60 ]; do
	sleep 0.5
	looks=$((looks + 1))
done
visit_code=$(sed -n 's/^code  *//p' "$work/let.out")
password=$(sed -n 's/^password  *//p' "$work/let.out")
[ -n "$visit_code" ] && [ -n "$password" ] || { echo "visit.sh: nobody was let in"; cat "$work/let.out"; exit 1; }

app_up
# The code in the first screen's field, and "Use this code"; then the name, which
# has the focus, a tap on the password's field, and the password with Enter.
# Typing on a loaded machine loses a letter now and then, which that machine
# cannot tell from another's code: up to three times, the fields emptied first.
attempt=0
until [ "$(came)" -ge 1 ] || [ "$attempt" -ge 3 ]; do
	attempt=$((attempt + 1))
	on_phone input swipe 540 560 540 560 90
	sleep 1
	on_phone input keyevent 123
	on_phone input keyevent $(printf '67 %.0s' $(seq 1 230))
	type_in "$visit_code"
	on_phone input keyevent 111
	sleep 1
	on_phone input swipe 540 640 540 640 90
	sleep 5
	on_phone input text al
	sleep 1
	on_phone input swipe 540 462 540 462 90
	sleep 1
	on_phone input text "$password"
	sleep 1
	shot asked
	on_phone input keyevent 66
	until_came 1
	shot tried
done
[ "$(came)" -ge 1 ]
check $? "the code, a name and the password log the phone in"
sleep 15
shot window
grep -q 'login:al ran rrpc status' "$work/daemon.log"
check $? "and its window reads that machine"

# Stopped, the app's host goes with it and so does the visit; the machine is
# remembered, and its button is the one under "Use this code".
on_phone am force-stop "$app"
sleep 3
app_up
shot again
check "$([ "$(python3 -I "$here/ask.py" "$(cat "$work/socket")" "get invite")" = "ok 1" ]; echo $?)" \
	"the invite that would join the estate is untouched"
[ "$failed" -eq 0 ] || { tail -15 "$work/daemon.log"; shot failed; exit 1; }
echo "visit.sh: all checks passed"
