#!/bin/sh
# An access point on 6 GHz (project.md 10.959), in Canada, where the
# regulatory database lets one start on the whole band. Asserted:
#
#   - with no `channel`, it is on channel 5 at 80 MHz by WPA3, and a station
#     joins it as Wi-Fi 6 -- one offering SAE by hash-to-element, as netcfgd's
#     own stations do (0228's `sae_pwe 2`): without it none may join on 6 GHz;
#   - a second plan has nothing to do, so what hostapd was started with is read
#     back as what the document says;
#   - `width` and `channel` changed restart it there: 160 MHz on 37, 40 on 229,
#     whose centres netcfgd works out;
#   - `owe = true` and a `login`-less WPA2 are the two halves of security: one
#     is taken, the other refused when it compiles;
#   - and the plan says beforehand where it cannot start: no country, the US.
#
# Always exits 0 and reports through /verdict/six, as the regdom rig's
# payloads do.
#
# HOW IT STOPS: every wait is bounded (the radios at 5 s, each association at
# 30 s), the steps are a fixed list, and the vm takes hostapd and
# wpa_supplicant with it.
set -u
PATH=/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/bin
export PATH
out=/verdict/six
: > "$out"
say() { echo "$*" >> "$out"; echo "six: $*"; }
mount -t tmpfs -o size=64m tmpfs /tmp 2>/dev/null
work=/tmp/six
mkdir -p "$work/etc/secrets" "$work/run" "$work/sta"

build=/repo/c
for program in netcfgd ncfg; do
	if [ ! -x "$build/$program" ]; then
		say "VERDICT bad: $build/$program is not built on the host"
		exit 0
	fi
done

modprobe mac80211_hwsim radios=2
n=0
while [ ! -e /sys/class/net/wlan1 ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -e /sys/class/net/wlan1 ] || { say "VERDICT bad: hwsim gave no second radio"; exit 0; }

printf 'correcthorse' > "$work/etc/secrets/six"
chmod 600 "$work/etc/secrets/six"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
failed=0
bad() { say "  $*"; failed=1; }

document() { # $1 the security, $2 the country's line, $3 other lines
	cat > "$work/etc/netcfgd.conf" <<CONF
interface wlan0 {
	config = "192.168.4.1/24"
}

access_point "six" {
	device = "wlan0"
	band = "6"
	$2
	$3
	wifi { $1 }
}
CONF
}
psk='psk = "@secret:six"'
canada='regdom = "CA"'
S() { wpa_cli -p "$work/sta" -i wlan1 "$@" 2>/dev/null; }
station() { # $1 the network's security lines
	old=$(cat "$work/sta.pid" 2>/dev/null)
	[ -n "$old" ] && kill "$old" 2>/dev/null
	n=0
	while [ -n "$old" ] && [ -d "/proc/$old" ] && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	rm -f "$work/sta/wlan1" "$work/sta.pid"
	cat > "$work/sta.conf" <<CONF
ctrl_interface=$work/sta
country=CA
sae_pwe=2
network={
	ssid="six"
	ieee80211w=2
	$1
}
CONF
	wpa_supplicant -B -P "$work/sta.pid" -i wlan1 -c "$work/sta.conf" -f "$work/sta.log" >/dev/null 2>&1
	n=0
	until S status | grep -q '^wpa_state=COMPLETED' || [ "$n" -gt 300 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	S signal_poll > "$work/poll"
	echo "$(S status | sed -n 's/^wpa_state=//p') $(S status | sed -n 's/^freq=//p') $(sed -n 's/^WIDTH=//p' "$work/poll") $(S status | sed -n 's/^key_mgmt=//p') $(S status | sed -n 's/^wifi_generation=//p')"
}
applied() { # $1 what, $2 the station's security, $3 what it should say
	"$build/ncfg" apply > "$work/apply.log" 2>&1
	rc=$?
	got=$(station "$2")
	"$build/ncfg" plan > "$work/plan.log" 2>&1
	again=$(grep -c '^nothing to do' "$work/plan.log")
	say "$1: apply rc=$rc; station: $got; plan again: $(grep -v observe "$work/plan.log" | head -1)"
	[ "$got" = "$3" ] || bad "expected: $3"
	[ "$again" -ge 1 ] || bad "the second plan was not empty"
	[ "$failed" -eq 0 ] || tail -4 "$work/apply.log" "$work/run/hostapd/wlan0.log" 2>/dev/null | sed 's/^/  | /' >> "$out"
}

sae='key_mgmt=SAE
	sae_password="correcthorse"'
document "$psk" "$canada" ""
applied "no channel and no width" "$sae" "COMPLETED 5975 80 MHz SAE 6"
document "$psk" "$canada" "channel = 37
	width = 160"
applied "channel 37 at 160 MHz" "$sae" "COMPLETED 6135 160 MHz SAE 6"
document "$psk" "$canada" "channel = 229
	width = 40"
applied "channel 229 at 40 MHz" "$sae" "COMPLETED 7095 40 MHz SAE 6"
document "owe = true" "$canada" "width = 20"
applied "owe at 20 MHz" "key_mgmt=OWE" "COMPLETED 5975 20 MHz OWE 6"

refused() { # $1 what, $2 a word of why
	"$build/ncfg" plan > "$work/plan.log" 2>&1
	say "$1: $(grep -E "6 GHz" "$work/plan.log" | head -2 | cut -c1-240 | tr '\n' ' ')"
	grep -q "$2" "$work/plan.log" || bad "the plan did not say so"
}
document 'psk = "@secret:six"
	proto = "wpa2"' "$canada" ""
refused "WPA2" "no open network and no WPA2"
document "open = true" "$canada" ""
refused "open" "no open network and no WPA2"
document "$psk" "" ""
refused "no country" "names no country"
document "$psk" 'regdom = "US"' ""
refused "the US" "in the US"

if [ "$failed" -ne 0 ]; then say "VERDICT bad"; else say "VERDICT ok"; fi
exit 0
