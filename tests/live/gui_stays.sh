#!/bin/sh
# The window closed goes to the tray, and started again it is the same one.
#
#     unshare -rn sh tests/live/gui_stays.sh
#
# project.md 10.1075. The program itself, on a display and a session bus of its own,
# with a daemon: closed as a window manager closes it, started a second time, and ended
# by File > Quit; and then on a desktop with no tray, where closing it has to end it.
#
# HOW IT STOPS: every wait is counted, and what it started is killed by pid in the trap.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
gui="${NCFG_GUI:-$repo/gui/build/netcfgd-gui}"
PATH="$PATH:/usr/sbin:/sbin"

# Not fatal under NCFG_LIVE, as in gui_wifi.sh: Qt and an X server are not asked of a
# machine that tests the daemon.
skip() {
	echo "gui_stays.sh: skipping: $1"
	exit 0
}
[ -x "$gui" ] || skip "the window is not built (make gui)"
[ -x "$build/netcfgd" ] || skip "netcfgd is not built (make -C c)"
for tool in Xvfb xdotool dbus-run-session python3; do
	command -v "$tool" >/dev/null 2>&1 || skip "no $tool"
done
python3 -c 'import dbus, gi' 2>/dev/null || skip "no python3-dbus and python3-gi, for a tray"
ip link set lo up 2>/dev/null || skip "no namespace to run in (unshare -rn)"

if [ "${1:-}" != inside ]; then
	exec dbus-run-session -- sh "$0" inside
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-stays.XXXXXX")
daemon= display= tray= window=
cleanup() {
	for one in $window $tray $display $daemon; do
		kill "$one" 2>/dev/null || true
	done
	for one in $window $tray $display $daemon; do
		wait "$one" 2>/dev/null || true
	done
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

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
until_is() { # $1 what it should say, $2... what is asked: the last answer
	want=$1
	shift
	tries=0
	while [ "$("$@")" != "$want" ] && [ "$tries" -lt 60 ]; do
		tries=$((tries + 1))
		sleep 0.25
	done
	"$@"
}

mkdir -p "$work/etc" "$work/run" "$work/home" "$work/xdg"
chmod 700 "$work/xdg"
: > "$work/etc/netcfgd.conf"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_STATE_DIR="$work/state"
export NCFG_RESOLV_CONF="$work/resolv.conf" HOME="$work/home" XDG_RUNTIME_DIR="$work/xdg"
unset WAYLAND_DISPLAY XDG_CONFIG_HOME XDG_DATA_HOME XDG_CURRENT_DESKTOP 2>/dev/null || true
export QT_QPA_PLATFORM=xcb

"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
Xvfb -displayfd 3 -screen 0 1200x800x24 -nolisten tcp 3> "$work/display" 2> /dev/null &
display=$!
has_display() { [ -s "$work/display" ] && echo yes || echo no; }
answers() { "$build/ncfg" status > /dev/null 2>&1 && echo yes || echo no; }
[ "$(until_is yes has_display)" = yes ] || skip "Xvfb does not start"
check "the daemon answers" "$(until_is yes answers)" yes
DISPLAY=":$(cat "$work/display")"
export DISPLAY

# A desktop's tray, as far as a program asks about one; it lists who came.
cat > "$work/tray.py" <<'PY'
import sys
import dbus, dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
NAME = "org.kde.StatusNotifierWatcher"


class tray(dbus.service.Object):
    @dbus.service.method(NAME, in_signature="s")
    def RegisterStatusNotifierItem(self, item):
        with open(sys.argv[1], "a") as out:
            out.write(item + "\n")

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, interface, name):
        return {"IsStatusNotifierHostRegistered": True, "ProtocolVersion": 0}[name]

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        return {"IsStatusNotifierHostRegistered": True, "ProtocolVersion": 0}


held = dbus.service.BusName(NAME, bus)
shown = tray(bus, "/StatusNotifierWatcher")
open(sys.argv[1], "w").close()
GLib.timeout_add_seconds(200, sys.exit)
GLib.MainLoop().run()
PY
python3 "$work/tray.py" "$work/icons" &
tray=$!
has_tray() { [ -f "$work/icons" ] && echo yes || echo no; }
check "there is a tray" "$(until_is yes has_tray)" yes

start() {
	timeout 120 "$gui" "$@" > "$work/gui.log" 2>&1 &
	window=$!
}
seen() { xdotool search --onlyvisible --name '^netcfgd' 2>/dev/null | wc -l; }
runs() { [ -n "$(sed 's/) Z.*/ended/;s/.*ended.*//' "/proc/$window/stat" 2>/dev/null)" ] && echo runs || echo ended; }
# What a window manager sends for its X; not every xdotool has a verb for it.
cat > "$work/close.py" <<'PY'
import ctypes
import sys

x = ctypes.CDLL("libX11.so.6")
x.XOpenDisplay.restype = ctypes.c_void_p
x.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
x.XInternAtom.restype = ctypes.c_ulong
x.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
x.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]


class message(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("sent", ctypes.c_int),
                ("display", ctypes.c_void_p), ("window", ctypes.c_ulong), ("kind", ctypes.c_ulong),
                ("format", ctypes.c_int), ("data", ctypes.c_long * 5), ("rest", ctypes.c_long * 24)]


display = x.XOpenDisplay(None)
window = int(sys.argv[1])
event = message(type=33, display=display, window=window, format=32,
                kind=x.XInternAtom(display, b"WM_PROTOCOLS", 0))
event.data[0] = x.XInternAtom(display, b"WM_DELETE_WINDOW", 0)
x.XSendEvent(display, window, 0, 0, ctypes.byref(event))
x.XSync(display, 0)
PY
press_x() {
	python3 "$work/close.py" "$(xdotool search --onlyvisible --name '^netcfgd' 2>/dev/null | head -n 1)" ||
		check "the X is pressed" no yes
}

start
check "it opens its window" "$(until_is 1 seen)" 1
press_x
check "closed, the window is gone" "$(until_is 0 seen)" 0
sleep 1
check "  and the program goes on" "$(runs)" runs
second=0
timeout 30 "$gui" > "$work/second.log" 2>&1 || second=$?
check "started again, it ends well" "$second" 0
check "  and the first one's window is back" "$(until_is 1 seen)" 1
check "  with one icon in the tray" "$(wc -l < "$work/icons")" 1
quiet=0
press_x
check "closed once more" "$(until_is 0 seen)" 0
timeout 30 "$gui" --tray > /dev/null 2>&1 || quiet=$?
sleep 1
check "one that starts in the tray asks for no window" "$quiet $(seen)" "0 0"
timeout 30 "$gui" > /dev/null 2>&1 || true
[ "$(until_is 1 seen)" = 1 ] || true
xdotool search --onlyvisible --name '^netcfgd' windowfocus --sync key ctrl+q 2>/dev/null || true
check "File's Quit ends it" "$(until_is ended runs)" ended

# An upgrade (10.1150): behind its icon it goes on as the file put in its place, the
# same process, and shows no window by itself; not while its window is up.
cp "$gui" "$work/netcfgd-gui"
installed=$gui
gui=$work/netcfgd-gui
export QTKIT_UPGRADE_MS=300
put_another() { # as dpkg does: another file by the same name
	cp "$installed" "$work/next"
	mv "$work/next" "$gui"
}
# $window is timeout(1), which has the program as its child for as long as it runs.
program() { pgrep -P "$window"; }
is_new() { [ "$(readlink "/proc/$(program)/exe")" = "$gui" ] && echo new || echo old; }
icons() { wc -l < "$work/icons"; }
had=$(icons)
start
check "one to be upgraded opens its window" "$(until_is 1 seen)" 1
check "  and has its icon" "$(until_is $((had + 1)) icons)" $((had + 1))
number=$(program)
put_another
sleep 3
check "  upgraded with its window up, it stays as it is" "$(is_new) $(seen)" "old 1"
press_x
check "  closed, it goes on as the new one" "$(until_is new is_new)" new
check "    with an icon again" "$(until_is $((had + 2)) icons)" $((had + 2))
sleep 1
check "    the same process, and no window by itself" "$(program) $(seen)" "$number 0"
timeout 30 "$gui" > /dev/null 2>&1 || true
check "    and its window when it is asked for" "$(until_is 1 seen)" 1
press_x
check "  closed again" "$(until_is 0 seen)" 0
# With netcfgd away the new one could not stay, so the old one does.
kill "$daemon"
wait "$daemon" 2>/dev/null || true
put_another
sleep 3
check "  upgraded with netcfgd away, it waits" "$(is_new) $(runs)" "old runs"
"$build/netcfgd" >> "$work/daemon.log" 2>&1 &
daemon=$!
check "    until netcfgd answers" "$(until_is new is_new)" new
kill "$window"
wait "$window" 2>/dev/null || true
unset QTKIT_UPGRADE_MS
gui=$installed

# The same desktop without one.
kill "$tray"
wait "$tray" 2>/dev/null || true
tray=
# The one a login starts waits a minute for a tray. Somebody who starts it from the menu
# meanwhile gets a window, and not "one is running already" about one that shows none.
start --login
sleep 3
check "one waiting at a login shows no window" "$(runs) $(seen)" "runs 0"
timeout 30 "$gui" > /dev/null 2>&1 || true
check "  until it is started from the menu" "$(until_is 1 seen)" 1
press_x
check "  and closed, with no tray, it ends" "$(until_is ended runs)" ended
start
check "with no tray it opens" "$(until_is 1 seen)" 1
press_x
check "  and closing it ends it" "$(until_is ended runs)" ended

if [ "$failures" -ne 0 ]; then
	sed 's/^/gui: /' "$work/gui.log" "$work/second.log"
	tail -n 5 "$work/daemon.log" | sed 's/^/daemon: /'
	echo "gui_stays.sh: $failures check(s) failed"
	exit 1
fi
echo "gui_stays.sh: all checks passed"
