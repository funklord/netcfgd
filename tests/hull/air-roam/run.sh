#!/bin/sh
# A roam within one network by netcfgd's own station (project.md 10.1091), on
# an air of hull's (hull 0.90-058): two vms each an access point, hostapd, one
# SSID and passphrase on channels 1 and 6, and a third the station -- netcfgd
# with `backend = "netcfgd"`, nothing of the access points in it. The signals
# are set by `hull air`, each machine's view of the others: the station joins
# the one at -40 over the one at -80; swapped, the link falls below -70 and
# the other is heard 40 dB above it, so it leaves for it; and with neither
# changed after that it stays.
#
#     sh tests/hull/air-roam/run.sh HULL      from the repository's root,
#                                             after `make -C c`
#
# What the station's radio is on, a line a second by `iw`, is the witness,
# beside what `ncfg wifi status` says. Needs hostapd and iw on the host, whose
# / the machines run on beneath an overlay.
#
# HOW IT STOPS: every machine is under `timeout`, its script ends by its loop's
# count, hostapd by its own timeout; the core is this run's own, under
# AIR_ROAM_DIR, removed at the start of the next.
set -u
HULL=$1
here=tests/hull/air-roam
[ -d "$here" ] || { echo "air-roam: run this from the repository's root"; exit 1; }
[ -x c/netcfgd ] || { echo "air-roam: build the C first: make -C c"; exit 1; }
for tool in /usr/sbin/hostapd /usr/sbin/iw; do
	[ -x "$tool" ] || { echo "air-roam: skipped: the host has no $tool, which the machines run"; exit 0; }
done
dir=${AIR_ROAM_DIR:-build/air-roam}
case "$dir" in
	/*|*..*|'') echo "air-roam: AIR_ROAM_DIR must be relative and inside the tree" >&2; exit 1 ;;
esac
rm -rf "${dir:?}"
mkdir -p "$dir/run" "$dir/payload"
dir=$(cd "$dir" && pwd)
chmod 700 "$dir/run"
XDG_RUNTIME_DIR=$dir/run
export XDG_RUNTIME_DIR
cp c/netcfgd "$dir/payload/netcfgd"
cp "$here/station.sh" "$dir/payload/station.sh"
air=roam-$$
failures=0
cases=0

fail() {
	failures=$((failures + 1))
	printf 'air-roam: FAIL: %s\n' "$1"
	printf '%s\n' "$2" | sed 's/^/    /'
}

ap() { # NAME CHANNEL ADDRESS
	printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "%s") (wifi (air "%s") (radios 1)) (command "/bin/sh" "-c" "printf %s > /tmp/h.conf; echo bssid=$(cat /sys/class/net/wlan0/address); ip addr add %s/24 dev wlan0; timeout 115 hostapd /tmp/h.conf > /dev/null"))\n' \
		"$1" "$air" "'interface=wlan0\\\\ndriver=nl80211\\\\nssid=house\\\\nhw_mode=g\\\\nchannel=$2\\\\nwpa=2\\\\nwpa_passphrase=password123\\\\nwpa_key_mgmt=WPA-PSK\\\\nrsn_pairwise=CCMP\\\\n'" \
		"$3" > "$dir/$1.conf"
}
ap ap1 1 192.168.77.1
ap ap2 6 192.168.77.3
printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "sta") (wifi (air "%s") (radios 1)) (volumes (volume (host "%s") (guest "/payload") (mode ro))) (command "/bin/sh" "/payload/station.sh"))\n' \
	"$air" "$dir/payload" > "$dir/sta.conf"

# `hull air` until the machine is on the air, ten seconds at most.
tell() { # RX SIGNALS...
	tries=0
	until "$HULL" air "$air" signal "$@" > "$dir/tell.out" 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 20 ] || { cat "$dir/tell.out"; return 1; }
		sleep 0.5
	done
}

(cd / && timeout -k 2 130 "$HULL" run -f "$dir/ap1.conf" > "$dir/ap1.out" 2>&1) &
ap1=$!
(cd / && timeout -k 2 130 "$HULL" run -f "$dir/ap2.conf" > "$dir/ap2.out" 2>&1) &
ap2=$!
sleep 3
(cd / && timeout -k 2 130 "$HULL" run -f "$dir/sta.conf" > "$dir/sta.out" 2>&1) &
sta=$!
told=""
# Near the first, far from the second; each hears the station as it is heard.
tell sta ap1=-40 ap2=-80 && tell ap1 sta=-40 && tell ap2 sta=-80 && told="near"
sleep 40
# Swapped: the second near, the first far but still in range.
tell sta ap1=-80 ap2=-40 && tell ap1 sta=-80 && tell ap2 sta=-40 && told="$told swapped"
wait $sta
wait $ap1
wait $ap2

out=$(cat "$dir/sta.out")
bssid1=$(sed -n 's/^bssid=//p' "$dir/ap1.out" | head -1)
bssid2=$(sed -n 's/^bssid=//p' "$dir/ap2.out" | head -1)
near=$(printf '%s\n' "$out" | grep -E '^t=(2[0-9]|3[0-9]) ')
# Given time to see the link fall, look, and join: from 30 s after the swap.
after=$(printf '%s\n' "$out" | grep -E '^t=(8[0-9]|9[0-9]) ')

cases=$((cases + 1))
[ "$told" = "near swapped" ] && [ -n "$bssid1" ] && [ -n "$bssid2" ] && [ "$bssid1" != "$bssid2" ] ||
	fail "the machines were not all on the air, or the access points named no BSSID" "told: $told
ap1: $(cat "$dir/ap1.out")
ap2: $(cat "$dir/ap2.out")
$out"
cases=$((cases + 1))
printf '%s\n' "$near" | grep -q "bssid=$bssid1" && ! printf '%s\n' "$near" | grep -q "bssid=$bssid2" ||
	fail "the station did not join the access point it heard at -40, and stay" "$out"
cases=$((cases + 1))
printf '%s\n' "$after" | grep -q "bssid=$bssid2" && ! printf '%s\n' "$after" | grep -q "bssid=$bssid1" ||
	fail "swapped, the station did not roam to the access point now near, and stay" "$out"
cases=$((cases + 1))
# The link's own figure is the kernel's average, still coming down from -40
# a few frames after the swap.
printf '%s\n' "$out" | grep -Eq "heard at -40 dBm, where this one is at -(7[5-9]|80) on average" ||
	fail "the station did not say why it left" "$(printf '%s\n' "$out" | grep -iE 'station|roam|heard' | tail -20)"

printf '%s\n' "$out" | grep -E '^t=' | awk 'NR % 10 == 0' | sed 's/^/air-roam: /'
printf 'air-roam: %u cases, %u failed\n' "$cases" "$failures"
[ "$failures" -eq 0 ]
