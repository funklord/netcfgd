#!/bin/sh
# A network nobody has configured, joined from a desktop's own menu (10.1200).
#
# `AddAndActivateConnection` as each kind of client calls it: with no settings at all
# and an access point, its password typed by a person into an agent on the very
# connection the call came by, which is GNOME's shape and the one that would wait for
# itself; with the password in the settings, which is nmcli's; and by somebody who
# holds `laptop` and no more.
#
# The radio is fake_supplicant.py's and nothing is sent by any real one.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
shim="${NCFG_NM_SHIM:-$repo/adapter/netcfgd-nm/c/netcfgd-nm}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "nm_join.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "nm_join.sh: skipping: $1"
	exit 0
}

[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
[ -x "$shim" ] || skip "netcfgd-nm is not built (make nm)"
command -v dbus-daemon >/dev/null 2>&1 || skip "no dbus-daemon"
python3 -c 'import dbus, gi' 2>/dev/null || skip "no python3-dbus and python3-gi"
if [ -z "${NCFG_JOIN_INSIDE:-}" ]; then
	unshare --map-root-user --map-auto --net true 2>/dev/null ||
		skip "no subordinate uid range in /etc/subuid, so there is nobody here but root"
	NCFG_JOIN_INSIDE=1 exec unshare --map-root-user --map-auto --net -- sh "$0" "$@"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-nmj.XXXXXX")
daemon=
fake=
bus=
shim_pid=
stranger=
cleanup() {
	for pid in $stranger $shim_pid $bus $daemon $fake; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	waited=0
	while [ -d "$work" ] && [ "$waited" -lt 50 ]; do
		rm -rf "$work" 2>/dev/null || sleep 0.1
		waited=$((waited + 1))
	done
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

mkdir -p "$work/etc" "$work/run" "$work/ctrl"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_RESOLV_CONF="$work/resolv.conf"
export NCFG_WPA_CTRL_DIR="$work/ctrl"
ip link add radio0 type dummy 2>/dev/null || skip "cannot make a link here"
cat > "$work/etc/netcfgd.conf" <<'CONF'
global { control { laptop = "any" } }
device radio0 {
	kind = "dummy"
	wifi { backend = "wpa_supplicant" }
}
interface radio0 { config = "10.7.8.1/24" }
# Written by hand, its secret under a name of its own and not stored yet.
network "Handmade" {
	ssid = "48616e64"
	wifi { psk = "@secret:shared" }
}
CONF

python3 "$repo/tests/live/fake_supplicant.py" "$work/ctrl" radio0 \
	"$work/run/supplicant/radio0.pid" > "$work/fake.log" 2>&1 &
fake=$!
until_there() {
	waited=0
	while [ ! -e "$1" ]; do
		waited=$((waited + 1))
		[ "$waited" -lt 150 ] || { echo "nm_join.sh: $1 never appeared" >&2; cat "$2" >&2; exit 1; }
		sleep 0.1
	done
}
until_there "$work/ctrl/radio0" "$work/fake.log"
"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
until_there "$work/run/fuzznet.sock" "$work/daemon.log"

cat > "$work/bus.conf" <<CONF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=$work/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow send_destination="*" eavesdrop="false"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
CONF
chmod 755 "$work"
dbus-daemon --config-file="$work/bus.conf" --nofork > "$work/bus.log" 2>&1 &
bus=$!
until_there "$work/bus" "$work/bus.log"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$work/bus"
"$shim" --session > "$work/nm.log" 2>&1 &
shim_pid=$!

cat > "$work/desktop.py" <<'PY'
import os
import socket
import sys
import time
import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

work, as_user = sys.argv[1], sys.argv[2]
if as_user != "0":
    os.setgroups([])
    os.setgid(int(as_user))
    os.setuid(int(as_user))
DBusGMainLoop(set_as_default=True)
loop = GLib.MainLoop()
bus = dbus.SessionBus()
NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
failures = 0


def check(what, got, want):
    global failures
    print(("ok   " if got == want else "FAIL ") + what)
    if got != want:
        failures += 1
        print("       expected: %r\n       actual:   %r" % (want, got))


class Agent(dbus.service.Object):
    """A desktop's agent: `types` is what the person does, None for Escape."""
    types = None
    asked = []
    slow = 300

    @dbus.service.method(NM + ".SecretAgent", in_signature="a{sa{sv}}osasu",
                         out_signature="a{sa{sv}}", async_callbacks=("answer", "refuse"))
    def GetSecrets(self, settings, path, group, hints, flags, answer, refuse):
        Agent.asked.append((bytes(settings["802-11-wireless"]["ssid"]).decode(),
                            str(settings["802-11-wireless-security"]["key-mgmt"]),
                            str(settings["connection"]["type"]), int(flags)))
        # Somebody else is served while the dialog stands open.
        meanwhile = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
        began = time.monotonic()
        meanwhile.call_blocking(NM, ROOT, NM, "state", "", (), timeout=10)
        Agent.meanwhile = time.monotonic() - began

        def done():
            Agent.typed = True
            typed = Agent.types.pop(0) if isinstance(Agent.types, list) else Agent.types
            if typed is None:
                refuse(dbus.DBusException("no", name=NM + ".SecretAgent.UserCanceled"))
            else:
                answer({group: {"psk": dbus.String(typed, variant_level=1)}})
            return False
        GLib.timeout_add(Agent.slow, done)


def wait_for_shim():
    for _ in range(150):
        try:
            bus.call_blocking(NM, ROOT, NM, "state", "", (), timeout=5)
            return
        except dbus.DBusException:
            time.sleep(0.1)
    raise SystemExit("the shim never answered")


def call(member, signature, arguments):
    """As a desktop does: by its loop, which goes on answering its agent."""
    said = []
    bus.call_async(NM, ROOT, NM, member, signature, arguments,
                   lambda *out: (said.append([str(o) for o in out]), loop.quit()),
                   lambda error: (said.append(error.get_dbus_message()), loop.quit()), timeout=60)
    loop.run()
    return said[0]


def get(path, interface, name):
    return bus.call_blocking(NM, path, "org.freedesktop.DBus.Properties", "Get", "ss",
                             (interface, name), timeout=20)


def access_point(name):
    for _ in range(100):
        for path in get(radio, NM + ".Device.Wireless", "AccessPoints"):
            if bytes(get(path, NM + ".AccessPoint", "Ssid")).decode() == name:
                return path
        time.sleep(0.2)
    raise SystemExit("no access point called " + name)


wait_for_shim()
radio = bus.call_blocking(NM, ROOT, NM, "GetDeviceByIpIface", "s", ("radio0",), timeout=20)
NOTHING = dbus.Dictionary({}, signature="sa{sv}")


def profile(path):
    return bus.call_blocking(NM, path, NM + ".Settings.Connection", "GetSettings", "", (),
                             timeout=20)


def add(name, settings=NOTHING):
    return call("AddAndActivateConnection", "a{sa{sv}}oo", (settings, radio, access_point(name)))


if as_user != "0":
    said = add("Guest")
    check("somebody who holds `laptop` joins a new network", len(said) == 2 and said[0][0], "/")
    said = call("AddAndActivateConnection", "a{sa{sv}}oo",
                ({"connection": {"type": "802-11-wireless", "id": "Fixed"},
                  "802-11-wireless": {"ssid": dbus.ByteArray(b"Fixed")},
                  "ipv4": {"method": "manual"}}, radio, "/"))
    check("  and does not configure its addresses", "`root` tier" in str(said), True)
    # Somebody else's agent is registered by now, and answers nobody (10.1207).
    for path in bus.call_blocking(NM, ROOT + "/Settings", NM + ".Settings", "ListConnections", "", (),
                                  timeout=20):
        if str(profile(path)["connection"]["id"]) == "Distant":
            bus.call_blocking(NM, path, NM + ".Settings.Connection", "Delete", "", (), timeout=20)
    said = add("Distant")
    check("another person's desktop is not asked for a password", "needs a password" in str(said), True)
    applet = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
    agent = Agent(applet, "/org/freedesktop/NetworkManager/SecretAgent")
    applet.call_blocking(NM, ROOT + "/AgentManager", NM + ".AgentManager", "Register", "s", ("applet",),
                         timeout=20)
    Agent.types = "a password of mine"
    said = add("Distant")
    check("  but one's own is, in another program", (isinstance(said, list) and len(said), len(Agent.asked)),
          (2, 1))
    sys.exit(1 if failures else 0)

# Two values one octet apart, in a refusal that is cut to fit: libdbus ends a program that
# hands it half a character.
cut = 0
for start in ("\"", "\"a"):
    try:
        bus.call_blocking(NM, ROOT + "/Settings", NM + ".Settings", "AddConnection", "a{sa{sv}}", ({
            "connection": {"type": "802-11-wireless", "id": "Named"},
            "802-11-wireless": {"ssid": dbus.ByteArray(b"Named")},
            "ipv4": {"method": "auto", "dns-data": [start + "\u00e9" * 400]}},), timeout=20)
    except dbus.DBusException as error:
        cut += "\u00e9" in str(error.get_dbus_message())
check("a refusal too long to say whole is said in whole characters", cut, 2)

said = add("HomeFiber")
check("with nobody to ask, a password is wanted", "needs a password" in str(said), True)

agent = Agent(bus, "/org/freedesktop/NetworkManager/SecretAgent")
bus.call_blocking(NM, ROOT + "/AgentManager", NM + ".AgentManager", "Register", "s", ("desk",),
                  timeout=20)
said = add("HomeFiber")
check("a prompt put away joins nothing", "nothing was saved" in str(said), True)
check("  and it was asked as the network it is",
      Agent.asked[-1], ("HomeFiber", "wpa-psk", "802-11-wireless", 5))
check("  with others served meanwhile", Agent.meanwhile < 5, True)
check("  and nothing was written", os.listdir(work + "/etc"), ["netcfgd.conf"])

def next_join_is_refused():
    """What the supplicant says of a wrong password, by the stand-in's own command."""
    here = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    here.bind(work + "/asker")
    here.connect(work + "/ctrl/radio0")
    here.send(b"FAIL_NEXT_JOIN WRONG_KEY")
    here.recv(64)
    here.close()
    os.unlink(work + "/asker")


next_join_is_refused()
Agent.types = ["a mistyped one", None]
said = add("HomeFiber")
check("a password that is wrong is asked for again", [one[3] for one in Agent.asked[-2:]], [5, 7])
check("  and nothing is kept of it", os.listdir(work + "/etc/conf.d") + os.listdir(work + "/etc/secrets"),
      [])
next_join_is_refused()
Agent.types = ["a mistyped one", "a good password"]
said = add("HomeFiber")
check("with a password typed it is joined", isinstance(said, list) and len(said), 2)
if isinstance(said, list):
    check("  and is a profile", str(profile(said[0])["connection"]["id"]), "HomeFiber")
    check("  active on the radio", said[1].rsplit("/", 1)[1], str(radio).rsplit("/", 1)[1])
else:
    print("       it said: " + said)
asked = len(Agent.asked)
said = add("HomeFiber")
check("chosen again it is joined as it is saved", (isinstance(said, list), len(Agent.asked)),
      (True, asked))

home = said[0]
next_join_is_refused()
Agent.types = ["the new password"]
said = call("ActivateConnection", "ooo", (home, radio, "/"))
check("a saved one whose password was changed is asked for the new one",
      (isinstance(said, list) and len(said), Agent.asked[-1][0], Agent.asked[-1][3]), (1, "HomeFiber", 7))
Agent.types = ["a good password"]
next_join_is_refused()
call("ActivateConnection", "ooo", (home, radio, "/"))
hand = [path for path in bus.call_blocking(NM, ROOT + "/Settings", NM + ".Settings",
                                           "ListConnections", "", (), timeout=20)
        if str(profile(path)["connection"]["id"]) == "Handmade"][0]
next_join_is_refused()
Agent.types = ["a mistyped one", "the shared one"]
said = call("ActivateConnection", "ooo", (hand, radio, "/"))
check("one written by hand is asked for its secret, and again", ([one[3] for one in Agent.asked[-2:]],
      open(work + "/etc/secrets/shared").read()), ([5, 7], "the shared one"))
# Somebody who types slowly: every client gives up on a call after 25 seconds.
Agent.slow = 24000
Agent.types = ["typed slowly enough"]
Agent.typed = False
said = add("Distant")
check("a caller is answered while somebody types", (len(said), said[0], Agent.typed), (2, "/", False))
GLib.timeout_add(10000, loop.quit)
loop.run()
check("  and it is joined when they have", os.path.exists(work + "/etc/conf.d/wifi-Distant.conf"), True)
Agent.slow = 300
asked = len(Agent.asked)
if os.path.exists(work + "/etc/conf.d/wifi-Distant.conf"):
    for path in bus.call_blocking(NM, ROOT + "/Settings", NM + ".Settings", "ListConnections", "", (),
                                  timeout=20):
        if str(profile(path)["connection"]["id"]) == "Distant":
            bus.call_blocking(NM, path, NM + ".Settings.Connection", "Delete", "", (), timeout=20)

said = add("Cafe")
check("an open network asks for nothing", (isinstance(said, list), len(Agent.asked)), (True, asked))

said = call("AddAndActivateConnection2", "a{sa{sv}}ooa{sv}",
            ({"802-11-wireless-security": {"key-mgmt": "wpa-psk", "psk": "another password"}},
             radio, access_point("Distant"), dbus.Dictionary({}, signature="sv")))
check("a password in the settings is used", (isinstance(said, list) and len(said), len(Agent.asked)),
      (3, asked))
said = call("AddAndActivateConnection2", "a{sa{sv}}ooa{sv}",
            (NOTHING, radio, access_point("Cafe"), {"persist": "volatile"}))
check("one to be forgotten again is refused", "not kept on disk" in str(said), True)
cafe = add("Cafe")[0]
bus.call_blocking(NM, cafe, NM + ".Settings.Connection", "Delete", "", (), timeout=20)
check("one joined from here is forgotten from here", os.path.exists(work + "/etc/conf.d/wifi-Cafe.conf"),
      False)
said = add("Enterprise")
check("one with a login says where it is added", "login or a certificate" in str(said), True)
said = call("AddAndActivateConnection", "a{sa{sv}}oo",
            ({"connection": {"type": "802-11-wireless", "id": "Hotspot"},
              "802-11-wireless": {"ssid": dbus.ByteArray(b"Mine"), "mode": "ap"}}, radio, "/"))
check("a desktop's hotspot is not saved as a network to join", "ncfg wifi share" in str(said), True)
sys.exit(1 if failures else 0)
PY

failed=0
python3 "$work/desktop.py" "$work" 0 || failed=1
secret=$(cat "$work/etc/secrets/HomeFiber" 2>/dev/null || true)
[ "$secret" = "a good password" ] && echo "ok   the password is where netcfgd keeps them" ||
	{ echo "FAIL the password is where netcfgd keeps them: $(ls -R "$work/etc" | tr '\n' ' ')"; failed=1; }
if grep -rq "good password" "$work/etc/conf.d" "$work/etc/netcfgd.conf"; then
	echo "FAIL   and not in a file that is read"
	failed=1
else
	echo "ok     and not in a file that is read"
fi
cat > "$work/stranger.py" <<'PY'
import os
import sys
import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

os.setgroups([])
os.setgid(1001)
os.setuid(1001)
DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
NM = "org.freedesktop.NetworkManager"


class Agent(dbus.service.Object):
    @dbus.service.method(NM + ".SecretAgent", in_signature="a{sa{sv}}osasu",
                         out_signature="a{sa{sv}}", async_callbacks=("answer", "refuse"))
    def GetSecrets(self, settings, path, group, hints, flags, answer, refuse):
        print("asked", flush=True)


agent = Agent(bus, "/org/freedesktop/NetworkManager/SecretAgent")
bus.call_blocking(NM, "/org/freedesktop/NetworkManager/AgentManager", NM + ".AgentManager", "Register",
                  "s", ("stranger",), timeout=20)
open(sys.argv[1], "w").close()
GLib.timeout_add(90000, sys.exit)
GLib.MainLoop().run()
PY
mkdir -m 777 "$work/stranger"
python3 "$work/stranger.py" "$work/stranger/there" > "$work/stranger.log" 2>&1 &
stranger=$!
until_there "$work/stranger/there" "$work/stranger.log"
python3 "$work/desktop.py" "$work" 1000 || failed=1
kill "$stranger" 2>/dev/null || true
wait "$stranger" 2>/dev/null || true
stranger=
# The same by NetworkManager's own client, where there is one: it lists what was heard,
# takes one, and waits for it to be active.
if command -v nmcli >/dev/null 2>&1; then
	export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
	timeout 30 nmcli connection delete Distant > "$work/nmcli.log" 2>&1 || true
	timeout 60 nmcli --wait 20 device wifi connect Distant password "one more password" \
		>> "$work/nmcli.log" 2>&1 || true
	if [ "$(cat "$work/etc/secrets/Distant" 2>/dev/null)" = "one more password" ]; then
		echo "ok   nmcli joins one by its password"
	else
		echo "FAIL nmcli joins one by its password"
		sed 's/^/  nmcli: /' "$work/nmcli.log"
		failed=1
	fi
fi
if [ "$failed" -eq 0 ]; then
	echo "nm_join.sh: all checks passed"
else
	tail -5 "$work/nm.log" | sed 's/^/  nm: /'
	tail -5 "$work/daemon.log" | sed 's/^/  netcfgd: /'
	echo "nm_join.sh: failed"
	exit 1
fi
