#!/bin/sh
# An alarm on a machine of the estate, said by a phone whose app is shut
# (project.md 10.1169). Run from the repository's root:
#
#     sh tests/hull/phone/alarms.sh HULL APK
#
# A hull phone is paired with a netcfgd in a network namespace of its own, as
# back.sh's. The app is put behind and its process ended, an alarm is raised on the
# host, and Android is told to run the job it would run within the quarter hour: the
# notification has to be there, by itself, and gone once the alarm is over. With
# PHONE_SHOT=FILE it keeps a picture of the shade with it.
#
# HOW IT STOPS: as common.sh says; every wait here is a count of looks.
set -u
rig=alarms.sh
. tests/hull/phone/common.sh

failures=0
check() { # $1 what, $2 0 where it holds
	if [ "$2" -eq 0 ]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}
host_says() { python3 -I "$here/ask.py" "$(cat "$work/socket")" "$1"; }
shown() { on_phone dumpsys notification --noredact | grep -q 'The array has lost a disk'; }
running() { on_phone pidof "$app:alarms" | grep -q '[0-9]'; }
job() { # run it, and wait until its process has come and gone
	on_phone cmd jobscheduler run -f "$app" 1 > "$work/job.said" 2>&1
	looks=0
	until running || [ "$looks" -ge 20 ]; do sleep 1; looks=$((looks + 1)); done
	came=$looks
	looks=0
	while running && [ "$looks" -lt 60 ]; do sleep 2; looks=$((looks + 1)); done
	[ "$came" -lt 20 ] && [ "$looks" -lt 60 ]
}

# Until the notification is there ($1 = 0) or gone (1): Android may end a job and
# begin it again, so its process going is not yet its answer.
until_shown() {
	looks=0
	while [ "$looks" -lt 45 ]; do
		shown
		[ $? -ne "$1" ] || return 0
		sleep 2
		looks=$((looks + 1))
	done
	return 1
}

pair_by_code
looks=0
until on_phone dumpsys window | grep -m1 mCurrentFocus | grep -q permissioncontroller; do
	[ "$looks" -lt 20 ] || break
	sleep 2
	looks=$((looks + 1))
done
[ "$looks" -lt 20 ]
check "once paired, Android asks whether it may show notifications" $?
on_phone pm grant "$app" android.permission.POST_NOTIFICATIONS
on_phone am force-stop "$app"
on_phone logcat -c
app_up
looks=0
# By its log, as `run-as` is refused for an app that is not a debug build.
until on_phone logcat -d | grep -q 'netcfgd[.]phone[.]alarms: .* stand' || [ "$looks" -ge 90 ]; do
	sleep 2
	looks=$((looks + 1))
done
[ "$looks" -lt 90 ]
check "allowed, it looks at the alarms while it is open" $?
on_phone dumpsys jobscheduler | grep -q "$app/.alarm_job"
check "  and Android has the look for while it is not" $?

# Behind, and its process ended as Android ends one: force-stop would take the job too.
on_phone input keyevent 3
sleep 3
# Android refuses while it still counts the app as in front, so it is asked again.
looks=0
while on_phone pidof "$app" | grep -q '[0-9]' && [ "$looks" -lt 30 ]; do
	on_phone am kill "$app"
	sleep 2
	looks=$((looks + 1))
done
[ "$looks" -lt 30 ]
check "the app is shut" $?
host_says 'add alarm rig.array critical The array has lost a disk' > "$work/raised"
grep -q '^ok' "$work/raised"
check "an alarm is raised on the host ($(cat "$work/raised"))" $?
job
check "the job runs and ends, its process with it" $?
until_shown 0
check "  and has said it" $?
if [ -n "${PHONE_SHOT:-}" ]; then
	on_phone cmd statusbar expand-notifications
	sleep 3
	on_phone screencap -p /sdcard/alarms.png
	"$adb" -s "$serial" pull /sdcard/alarms.png "$PHONE_SHOT" > /dev/null 2>&1
	on_phone cmd statusbar collapse
fi
host_says 'remove alarm rig.array' > /dev/null
job
check "the job runs again" $?
until_shown 1
check "  and has taken it down, the alarm being over" $?
app_up
on_phone pidof "$app" | grep -q '[0-9]'
check "the app opens again after it" $?
! on_phone logcat -d -b crash | grep -q "$app"
check "and nothing crashed" $?

if [ "$failures" -ne 0 ]; then
	on_phone logcat -d | grep -E 'netcfgd[.]|qt_in_job|JobService|AndroidRuntime' | tail -40 | cut -c1-200
	cat "$work/job.said"
	echo "alarms.sh: $failures check(s) failed"
	exit 1
fi
echo "alarms.sh: all checks passed"
