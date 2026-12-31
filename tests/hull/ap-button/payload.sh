#!/bin/sh
# A device joins by its button (project.md 10.1183): netcfgd's access point on wlan0, by a real
# hostapd over hwsim's air, and wpa_supplicant as the printer, which is told no passphrase.
# Asserted:
#
#   - `ncfg wifi button` is refused, with the key to write, where the block does not say it;
#   - `join_button = true` restarts the access point for that field, and a second plan is empty;
#   - a device whose button is pressed with the access point's not pressed does not join;
#   - pressed on both sides it joins, given the network's own passphrase, and `ncfg` names it;
#   - two devices pressed at once are both kept out, and said to be.
#
# Always exits 0 and reports through /verdict/ap-button.
#
# HOW IT STOPS: each wait is bounded (radios and socket 5 s, a join 60 s, a press 130 s by
# `ncfg` itself), the steps are a fixed list, and the vm takes every process with it.
set -u
PATH=/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/bin
export PATH
out=/verdict/ap-button
: > "$out"
failed=0
say() { echo "$*" >> "$out"; echo "ap-button: $*"; }
ok() { say "ok   $1"; }
bad() { say "FAIL $1"; failed=1; }
mount -t tmpfs -o size=64m tmpfs /tmp 2>/dev/null
work=/tmp/ap-button
mkdir -p "$work/etc/secrets" "$work/run" "$work/one" "$work/two"
build=/repo/c
for program in netcfgd ncfg; do
	[ -x "$build/$program" ] ||
		{ say "VERDICT bad: $build/$program is not built on the host"; exit 0; }
done
modprobe mac80211_hwsim radios=3
n=0
while [ ! -e /sys/class/net/wlan2 ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -e /sys/class/net/wlan2 ] || { say "VERDICT bad: hwsim gave no third radio"; exit 0; }
mac=$(cat /sys/class/net/wlan1/address)

printf 'correcthorse' > "$work/etc/secrets/home"
chmod 600 "$work/etc/secrets/home"
config() { # $1 a line more in the access point
	cat > "$work/etc/netcfgd.conf" <<CONF
interface wlan0 { config = "192.168.4.1/24" }
access_point "home" {
	device = "wlan0"
	ssid = "686f6d65"
	channel = 6
	$1
	wifi { psk = "@secret:home" }
}
CONF
}
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
config ""
"$build/ncfg" apply > "$work/apply.log" 2>&1 || bad "the access point is started"
"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
n=0
until "$build/ncfg" wifi clients wlan0 > /dev/null 2>&1 || [ "$n" -gt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
if "$build/ncfg" wifi button wlan0 > "$work/off.txt" 2>&1; then
	bad "a button nobody turned on is refused"
elif grep -q 'join_button = true' "$work/off.txt"; then
	ok "a button nobody turned on is refused, with what turns it on"
else
	bad "a button nobody turned on is refused with what turns it on"
fi
kill "$daemon"
wait "$daemon" 2>/dev/null

config "join_button = true"
"$build/ncfg" plan > "$work/plan.log" 2>&1
grep -q 'access_point.join_button' "$work/plan.log" && ok "turned on, the access point is restarted for it" ||
	bad "turned on, the access point is restarted for it"
"$build/ncfg" apply > "$work/apply2.log" 2>&1
"$build/ncfg" plan > "$work/again.log" 2>&1
grep -q '^nothing to do' "$work/again.log" && ok "and a second plan has nothing to do" ||
	bad "and a second plan has nothing to do"
"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!

station() { # $1 the directory, $2 the radio
	printf 'ctrl_interface=%s\nupdate_config=1\ndevice_type=3-0050F204-1\n' "$work/$1" > "$work/$1.conf"
	wpa_supplicant -B -i "$2" -c "$work/$1.conf" -f "$work/$1.log" > /dev/null 2>&1
}
station one wlan1
station two wlan2
A() { wpa_cli -p "$work/one" -i wlan1 "$@" 2>/dev/null; }
B() { wpa_cli -p "$work/two" -i wlan2 "$@" 2>/dev/null; }
joined() { # $1 A or B, $2 tenths of a second
	n=0
	until $1 status | grep -q '^wpa_state=COMPLETED' || [ "$n" -gt "$2" ]; do
		sleep 0.1
		n=$((n + 1))
	done
	$1 status | grep -q '^wpa_state=COMPLETED'
}
A wps_pbc > /dev/null
if joined A 100; then
	bad "a device pressed alone does not join"
else
	ok "a device pressed alone does not join"
fi
A wps_cancel > /dev/null

"$build/ncfg" wifi button wlan0 > "$work/button.txt" 2>&1 &
press=$!
sleep 2
A wps_pbc > /dev/null
joined A 600 && ok "pressed on both sides, it joins" || bad "pressed on both sides, it joins"
if wait "$press"; then
	ok "and ncfg says it did"
else
	bad "and ncfg says it did"
fi
grep -qi "^$mac has joined \"home\"" "$work/button.txt" && ok "  by its address" || bad "  by its address"
grep -q 'psk="correcthorse"' "$work/one.conf" && ok "  given the network's own passphrase" ||
	bad "  given the network's own passphrase"

A disconnect > /dev/null
A remove_network all > /dev/null
# The two minutes of the presses before are over for an access point that looks for overlap.
sleep 125
A wps_pbc > /dev/null
B wps_pbc > /dev/null
sleep 8
"$build/ncfg" wifi button wlan0 > "$work/overlap.txt" 2>&1 && bad "two devices at once are kept out" ||
	{ grep -q 'at once' "$work/overlap.txt" && ok "two devices at once are kept out, and it is said" ||
	    bad "two devices at once are kept out, and it is said"; }
if joined A 1 || joined B 1; then bad "  and neither joined"; else ok "  and neither joined"; fi

if [ "$failed" -ne 0 ]; then
	for file in off button overlap; do
		sed "s/^/  $file: /" "$work/$file.txt" >> "$out"
	done
	for file in plan apply2 daemon one; do
		tail -n 15 "$work/$file.log" | sed "s/^/  $file: /" >> "$out"
	done
	tail -n 30 "$work/run/hostapd/wlan0.log" | sed 's/^/  hostapd: /' >> "$out"
	hostapd_cli -p "$work/run/hostapd" -i wlan0 wps_get_status 2>&1 | sed 's/^/  status: /' >> "$out"
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
