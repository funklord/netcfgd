#!/bin/sh
# A walk between two access points of one network (project.md 10.1091), on an
# air of hull's with places, shadowing and fading (hull 0.90-066): two vms
# each an access point, hostapd, one SSID on channels 1 and 6, 80 m apart, and
# a third the station, which joins the first from 5 m, walks to 5 m from the
# second and back at 1.4 m/s, then stands at the midpoint for 90 s.
#
#     sh tests/hull/air-walk/run.sh HULL WHO SEED [ROAM_AFTER_S GAP_S]
#                                     from the repository's root, after
#                                     `make -C c`; WHO is netcfgd or
#                                     wpa_supplicant, the control
#
# The air's model is the default (40 dB at a metre, 30 dB a decade, 20 dBm
# sent), so each link is -41 dBm at 5 m, -68 at the midpoint and -76 at 75 m,
# with 4 dB of shadowing on each link and 3 dB of fading every 200 ms, both
# drawn from SEED, so a run can be had again. analyse.py reads what the
# station's radio was on every 200 ms, a ping across every 200 ms, and hull's
# record of the air, and says when it roamed against where the links cross.
#
# HOW IT STOPS: every machine is under `timeout`, the station's script ends by
# its own clock, hostapd by its timeout; the core is this run's own, under
# AIR_WALK_DIR, removed at the start of the next run of the same WHO and SEED.
set -u
HULL=$1
who=$2
seed=$3
roam_after=${4:-35}
gap=${5:-3}
here=tests/hull/air-walk
[ -d "$here" ] || { echo "air-walk: run this from the repository's root"; exit 1; }
[ -x c/netcfgd ] || { echo "air-walk: build the C first: make -C c"; exit 1; }
for tool in /usr/sbin/hostapd /usr/sbin/iw /sbin/wpa_supplicant /usr/bin/python3; do
	[ -x "$tool" ] || { echo "air-walk: skipped: the host has no $tool, which the run needs"; exit 0; }
done
case "$who" in
	netcfgd|wpa_supplicant) ;;
	*) echo "air-walk: WHO is netcfgd or wpa_supplicant, not $who" >&2; exit 1 ;;
esac
case "$seed" in
	''|*[!0-9]*) echo "air-walk: SEED is a number, not $seed" >&2; exit 1 ;;
esac
dir=${AIR_WALK_DIR:-build/air-walk}/$who-$seed
case "$dir" in
	/*|*..*) echo "air-walk: AIR_WALK_DIR must be relative and inside the tree" >&2; exit 1 ;;
esac
rm -rf "${dir:?}"
mkdir -p "$dir/run" "$dir/payload"
dir=$(cd "$dir" && pwd)
chmod 700 "$dir/run"
XDG_RUNTIME_DIR=$dir/run
export XDG_RUNTIME_DIR
cp c/netcfgd "$dir/payload/netcfgd"
cp "$here/station.sh" "$dir/payload/station.sh"
air=walk-$$
# The station samples for this long by its own clock: a join of up to a
# minute, 10 s on the first, the walk's 245 s and a margin.
seconds=330

ap() { # NAME CHANNEL
	printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "%s") (wifi (air "%s") (radios 1)) (command "/bin/sh" "-c" "printf %s > /tmp/h.conf; echo bssid=$(cat /sys/class/net/wlan0/address); ip addr add 192.168.77.1/24 dev wlan0; timeout 400 hostapd /tmp/h.conf > /dev/null"))\n' \
		"$1" "$air" "'interface=wlan0\\\\ndriver=nl80211\\\\nssid=house\\\\nhw_mode=g\\\\nchannel=$2\\\\nwpa=2\\\\nwpa_passphrase=password123\\\\nwpa_key_mgmt=WPA-PSK\\\\nrsn_pairwise=CCMP\\\\n'" \
		> "$dir/$1.conf"
}
ap ap1 1
ap ap2 6
printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "sta") (wifi (air "%s") (radios 1)) (volumes (volume (host "%s") (guest "/payload") (mode ro))) (command "/bin/sh" "/payload/station.sh" "%s" "%s"))\n' \
	"$air" "$dir/payload" "$who" "$seconds" > "$dir/sta.conf"

# `hull air` until the machine is on the air, twenty seconds at most.
air() {
	tries=0
	until "$HULL" air "$air" "$@" > "$dir/air.out" 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 40 ] || { cat "$dir/air.out"; return 1; }
		sleep 0.5
	done
}
now() { date +%s.%N; }

(cd / && timeout -k 2 420 "$HULL" run -f "$dir/ap1.conf" > "$dir/ap1.out" 2>&1) &
ap1=$!
(cd / && timeout -k 2 420 "$HULL" run -f "$dir/ap2.conf" > "$dir/ap2.out" 2>&1) &
ap2=$!
sleep 3
(cd / && timeout -k 2 420 "$HULL" run -f "$dir/sta.conf" > "$dir/sta.out" 2>&1) &
sta=$!
told=""
air place ap1 0 0 && air place ap2 80 0 && air place sta 5 0 &&
	air model shadow=4 fading=3 seed="$seed" && told=placed
# hull's record of the air, where it has one (0.90-067): what the station
# heard from each, where it stood. Without it the walk's start is the host's
# and the shadowing what the station heard at each end.
echo "record=$(now)" > "$dir/times"
"$HULL" air "$air" record "$dir/walk.rec" > "$dir/record.out" 2>&1 ||
	echo "air-walk: this hull keeps no record of an air; the walk is timed by the host" > "$dir/record.out"

# The guest's clock, read as its line arrives, and then its join, a minute
# at most, polled every 200 ms.
tries=0
until grep -q '^clock=' "$dir/sta.out" 2> /dev/null || [ "$tries" -ge 600 ]; do
	sleep 0.2
	tries=$((tries + 1))
done
echo "host_clock=$(now)" >> "$dir/times"
echo "guest_$(grep -m1 '^clock=' "$dir/sta.out")" >> "$dir/times"
tries=0
until grep -q '^s .* bssid=' "$dir/sta.out" 2> /dev/null || [ "$tries" -ge 300 ]; do
	sleep 0.2
	tries=$((tries + 1))
done
grep -q '^s .* bssid=' "$dir/sta.out" && told="$told joined"
sleep 10
echo "walk=$(now)" >> "$dir/times"
# Out, standing, back, standing, to the midpoint, and standing there.
"$HULL" air "$air" move sta 75 0 50 75 0 15 5 0 50 5 0 15 40 0 25 40 0 90 > "$dir/move.out" 2>&1 &&
	told="$told walked"
echo "walked=$(now)" >> "$dir/times"
wait $sta
[ -s "$dir/walk.rec" ] && "$HULL" air "$air" record stop >> "$dir/record.out" 2>&1
wait $ap1
wait $ap2
echo "bssid1=$(sed -n 's/^bssid=//p' "$dir/ap1.out" | head -1)" >> "$dir/times"
echo "bssid2=$(sed -n 's/^bssid=//p' "$dir/ap2.out" | head -1)" >> "$dir/times"

result=0
if [ "$told" != "placed joined walked" ]; then
	echo "air-walk: $who seed $seed: FAIL: the walk did not happen: $told"
	sed 's/^/    /' "$dir/air.out" "$dir/move.out" | head -20
	tail -20 "$dir/sta.out" | sed 's/^/    sta: /'
	exit 1
fi
python3 -I "$here/analyse.py" "$dir" "$roam_after" "$gap" > "$dir/verdict" || result=1
sed "s/^/air-walk: $who seed $seed: /" "$dir/verdict"
exit $result
