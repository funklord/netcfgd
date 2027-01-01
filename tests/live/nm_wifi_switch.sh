#!/bin/sh
# A desktop's own Wi-Fi switch, and who may turn it (10.1198); what a desktop is told its user
# may do, and its main connection (10.1199).
#
# An applet of NetworkManager's turns Wi-Fi off by writing its `WirelessEnabled`.
# This drives that on a private bus, as root, as somebody in the group the
# `laptop` tier is opened to, and as somebody who is not in it.
#
# No radio is touched: the device is a file by `NCFG_RFKILL_DEV`, and the switch
# as the daemon reads it is in a made-up /sys by `NCFG_SYS_ROOT`.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
shim="${NCFG_NM_SHIM:-$repo/adapter/netcfgd-nm/c/netcfgd-nm}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "nm_wifi_switch.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "nm_wifi_switch.sh: skipping: $1"
	exit 0
}

[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
[ -x "$shim" ] || skip "netcfgd-nm is not built (make nm)"
for tool in dbus-daemon dbus-send setpriv ip; do
	command -v "$tool" >/dev/null 2>&1 || skip "no $tool"
done
# Somebody else than root, and a group of theirs: more than one id to be.
if [ -z "${NCFG_SWITCH_INSIDE:-}" ]; then
	unshare --map-root-user --map-auto --net true 2>/dev/null ||
		skip "no subordinate uid range in /etc/subuid, so there is nobody here but root"
	NCFG_SWITCH_INSIDE=1 exec unshare --map-root-user --map-auto --net -- sh "$0" "$@"
fi
gid=$(sed -n 's/^tty:[^:]*:\([0-9]*\):.*/\1/p' /etc/group)
[ -n "$gid" ] || skip "no group called tty to open the tier to"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-nmsw.XXXXXX")
daemon=
bus=
shim_pid=
cleanup() {
	for pid in $shim_pid $bus $daemon; do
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

fake=$work/sys
mkdir -p "$work/etc" "$work/run" "$fake/class/net/radio0/wireless" \
	"$fake/class/net/radio0/phy80211" "$fake/class/rfkill/rfkill0"
echo phy-fake > "$fake/class/net/radio0/phy80211/name"
echo phy-fake > "$fake/class/rfkill/rfkill0/name"
echo wlan > "$fake/class/rfkill/rfkill0/type"
echo 0 > "$fake/class/rfkill/rfkill0/soft"
echo 0 > "$fake/class/rfkill/rfkill0/hard"
: > "$work/rfkill"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_RESOLV_CONF="$work/resolv.conf"
export NCFG_SYS_ROOT="$fake" NCFG_SYS_CLASS_NET="$fake/class/net" NCFG_RFKILL_DEV="$work/rfkill"

ip link add radio0 type dummy || skip "cannot make a link here"
ip link add wan0 type dummy
cat > "$work/etc/netcfgd.conf" <<'CONF'
global { control { laptop = "group:tty" } }
device radio0 { wifi { } }
interface radio0 { config = "null" }
interface wan0 {
	config = ["192.0.2.2/24"]
	routes = ["default via 192.0.2.1"]
}
CONF

"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
while [ ! -e "$work/run/fuzznet.sock" ]; do
	waited=$((waited + 1))
	[ "$waited" -lt 100 ] || { cat "$work/daemon.log" >&2; exit 1; }
	sleep 0.1
done

# A session's bus takes its own user's connections only, and this one is asked by two.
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
export DBUS_SESSION_BUS_ADDRESS="unix:path=$work/bus"
waited=0
while [ ! -S "$work/bus" ]; do
	waited=$((waited + 1))
	[ "$waited" -lt 100 ] || { cat "$work/bus.log" >&2; exit 1; }
	sleep 0.1
done
"$shim" --session > "$work/nm.log" 2>&1 &
shim_pid=$!

NM=org.freedesktop.NetworkManager
call() {
	method=$1
	shift
	dbus-send --session --print-reply=literal --reply-timeout=20000 --dest=$NM \
		/org/freedesktop/NetworkManager "org.freedesktop.DBus.Properties.$method" "string:$NM" "$@" 2>&1
}
get() { call Get "string:$1" | sed 's/^ *variant *//;s/ *$//'; }
# As somebody of user id 1000 and the groups named.
desktop() {
	groups=$1
	shift
	setpriv --reuid 1000 --regid 1000 $groups dbus-send --session --print-reply=literal \
		--reply-timeout=20000 --dest=$NM /org/freedesktop/NetworkManager \
		org.freedesktop.DBus.Properties.Set "string:$NM" string:WirelessEnabled \
		"variant:boolean:$1" 2>&1
}
until_is() {
	waited=0
	while [ "$(get "$1")" != "$2" ] && [ "$waited" -lt 100 ]; do
		waited=$((waited + 1))
		sleep 0.1
	done
	get "$1"
}
record() { od -An -tx1 "$work/rfkill" | tr -d ' \n'; }

check "Wi-Fi is said to be on" "$(until_is WirelessEnabled "boolean true")" "boolean true"
check "  and there to have" "$(get RadioFlags)" "uint32 1"

check "somebody outside the group is refused" \
	"$(desktop --clear-groups false | grep -c "opens to the group .tty., and you are not in it")" 1
check "  and nothing was written" "$(record)" ""
check "somebody in it turns Wi-Fi off" "$(desktop "--groups $gid" false)" ""
# index 0, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE_ALL, soft, hard.
check "  which blocks every radio" "$(record)" "0000000001030100"

echo 1 > "$fake/class/rfkill/rfkill0/soft"
check "a radio switched off is said to be" "$(until_is WirelessEnabled "boolean false")" "boolean false"
check "  and the machine's own switch is not" "$(get WirelessHardwareEnabled)" "boolean true"
check "somebody in it turns Wi-Fi on" "$(desktop "--groups $gid" true)" ""
check "  which unblocks them" "$(record)" "0000000001030000"
echo 0 > "$fake/class/rfkill/rfkill0/soft"
check "  and is said" "$(until_is WirelessEnabled "boolean true")" "boolean true"

echo 1 > "$fake/class/rfkill/rfkill0/hard"
check "the machine's own switch is said to be off" \
	"$(until_is WirelessHardwareEnabled "boolean false")" "boolean false"
check "  and turning Wi-Fi on names it" \
	"$(call Set string:WirelessEnabled variant:boolean:true | grep -c 'a switch or key on the machine itself')" 1

# What changes the configuration is `root`'s, whoever holds `laptop`.
check "the group does not write the configuration" \
	"$(setpriv --reuid 1000 --regid 1000 --groups "$gid" dbus-send --session --print-reply=literal \
		--dest=$NM /org/freedesktop/NetworkManager/Settings $NM.Settings.ReloadConnections 2>&1 |
		grep -c "needs netcfgd's .root. tier")" 1

may() {
	setpriv --reuid 1000 --regid 1000 $1 dbus-send --session --print-reply --dest=$NM \
		/org/freedesktop/NetworkManager $NM.GetPermissions 2>&1 | tr -d ' \n' |
		grep -o "$2\"string\"[a-z]*" | sed 's/.*"//'
}
check "somebody in the group is told they may turn Wi-Fi off" \
	"$(may "--groups $gid" enable-disable-wifi)" yes
check "  and join networks" "$(may "--groups $gid" network-control)" yes
check "  and not change the configuration" "$(may "--groups $gid" settings.modify.system)" no
check "somebody outside it that they may not" "$(may --clear-groups enable-disable-wifi)" no

primary=$(until_is PrimaryConnectionType 802-3-ethernet)
check "the main connection is the one with the way out" "$primary" 802-3-ethernet
path=$(get PrimaryConnection | sed 's/^object path //')
check "  which is wan0's" \
	"$(dbus-send --session --print-reply=literal --dest=$NM "$path" \
		org.freedesktop.DBus.Properties.Get string:$NM.Connection.Active string:Id 2>&1 |
		sed 's/^ *variant *//;s/ *$//')" wan0
sed -i "/routes = /d" "$work/etc/netcfgd.conf"
"$build/ncfg" apply > "$work/apply.log" 2>&1 || true
check "  and none once there is none" "$(until_is PrimaryConnection "/" | tr -d ' ')" "/"
check "a desktop may ask how the internet is" \
	"$(dbus-send --session --print-reply=literal --dest=$NM /org/freedesktop/NetworkManager \
		$NM.CheckConnectivity 2>&1 | grep -c 'uint32 [0-4]')" 1

if [ "$failures" -eq 0 ]; then
	echo "nm_wifi_switch.sh: all checks passed"
else
	sed 's/^/  nm: /' "$work/nm.log" | tail -5
	echo "nm_wifi_switch.sh: $failures check(s) failed"
	exit 1
fi
