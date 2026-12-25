#!/bin/sh
# A walk between two access points of one network (project.md 10.1091,
# 10.1126), on an air of hull's with places, shadowing and fading (hull
# 0.90-068): two vms each an access point, hostapd, one SSID on channels 1 and
# 6, 80 m apart, and a third the station, which joins the first standing 5 m
# from it for 50 s, walks to 5 m from the second and back at 1.4 m/s, then
# stands at the midpoint for 90 s -- every place and the walk in the machines'
# specs, the walk begun by hull as the station's machine runs.
#
#     sh tests/hull/air-walk/run.sh HULL WHO SEED [ROAM_AFTER_S GAP_S DUE_S]
#                                     from the repository's root, after
#                                     `make -C c`; WHO is netcfgd or
#                                     wpa_supplicant, the control; SEED a
#                                     number, wall-N for seed N with a
#                                     wall, or 5ghz-N for seed N with the
#                                     access points on 5 GHz
#
# The air's model is the default (40 dB at a metre, 30 dB a decade, 20 dBm
# sent), so each link is -41 dBm at 5 m, -68 at the midpoint and -76 at 75 m,
# with 4 dB of shadowing on each link and 3 dB of fading every 200 ms, both
# drawn from SEED, so a run can be had again. With a wall, a 12 dB wall across
# the way at 60 m, a room's doorway, and no shadowing: the links cross at
# 57.2 m with the second behind the wall, nearer and quieter, and at 60 m the
# first falls 12 dB as the second rises 12. On 5 GHz (10.1127), the access
# points on channels 36 and 44 in SE's domain, which the station's kernel
# does not know, so it looks there by listening for beacons, as a station of
# the world domain does: a look takes longer, and the 5 GHz channels come
# after the 2.4 GHz ones. The air's model is the same on both bands. hull's
# record of the air has where the station stood and what it heard of each,
# every 200 ms with the host's UTC, and each decision the station logged,
# marked as the host reads it; analyse.py reads it beside what the station's
# radio was on every 200 ms and a ping across every 200 ms, and says when it
# roamed against the signals.
#
# HOW IT STOPS: every machine is under `timeout`, the station's script ends by
# its own clock, hostapd by its timeout, the marking of decisions with the
# station's machine (`tail --pid`); the core is this run's own, under
# AIR_WALK_DIR, removed at the start of the next run of the same WHO and SEED.
set -u
HULL=$1
who=$2
seed=$3
roam_after=${4:-35}
gap=${5:-3}
due=${6:-30}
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
wall=""
five=""
case "$seed" in
	wall-*) wall=yes; draw=${seed#wall-} ;;
	5ghz-*) five=yes; draw=${seed#5ghz-} ;;
	*) draw=$seed ;;
esac
case "$draw" in
	''|*[!0-9]*) echo "air-walk: SEED is a number or wall-N, not $seed" >&2; exit 1 ;;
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
# The station samples for this long by its own clock: 50 s standing to join,
# the walk's 245 s and a margin.
seconds=330

# A domain is set in the machine's kernel first where given, its database read
# again: the kernel tried to before the root was mounted, and a domain asked
# for then stays the world's, where no access point may begin on 5 GHz.
ap() { # NAME CHANNEL X MODE DOMAIN
	if [ -n "$5" ]; then
		domain='iw reg reload; sleep 1; iw reg set '"$5"'; n=0; until iw reg get | grep -q country.'"$5"' || [ $n -ge 20 ]; do sleep 0.5; n=$((n + 1)); done; '
		country="country_code=$5\\\\nieee80211d=1\\\\n"
	else
		domain=""
		country=""
	fi
	printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "%s") (wifi (air "%s") (radios 1)) (place (x %s) (y 0)) (command "/bin/sh" "-c" "%sprintf %s > /tmp/h.conf; echo bssid=$(cat /sys/class/net/wlan0/address); ip addr add 192.168.77.1/24 dev wlan0; timeout 400 hostapd /tmp/h.conf > /dev/null"))\n' \
		"$1" "$air" "$3" "$domain" "'interface=wlan0\\\\ndriver=nl80211\\\\nssid=house\\\\nhw_mode=$4\\\\nchannel=$2\\\\n$country""wpa=2\\\\nwpa_passphrase=password123\\\\nwpa_key_mgmt=WPA-PSK\\\\nrsn_pairwise=CCMP\\\\n'" \
		> "$dir/$1.conf"
}
if [ -n "$five" ]; then
	ap ap1 36 0 a SE
	ap ap2 44 80 a SE
else
	ap ap1 1 0 g ""
	ap ap2 6 80 g ""
fi
# Standing 5 m from the first for 50 s to join it, then out, standing, back,
# standing, to the midpoint, and standing there.
walk='(walk (to (x 5) (y 0) (seconds 50)) (to (x 75) (y 0) (seconds 50)) (to (x 75) (y 0) (seconds 15)) (to (x 5) (y 0) (seconds 50)) (to (x 5) (y 0) (seconds 15)) (to (x 40) (y 0) (seconds 25)) (to (x 40) (y 0) (seconds 90)))'
printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "sta") (wifi (air "%s") (radios 1)) (place (x 5) (y 0) %s) (volumes (volume (host "%s") (guest "/payload") (mode ro))) (command "/bin/sh" "/payload/station.sh" "%s" "%s"))\n' \
	"$air" "$walk" "$dir/payload" "$who" "$seconds" > "$dir/sta.conf"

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
# The air, its record and its walls before the station is made.
told=""
if [ -n "$wall" ]; then
	air model shadow=0 fading=3 seed="$draw" && air wall 60 -10 60 10 12 && told=air
else
	air model shadow=4 fading=3 seed="$draw" && told=air
fi
"$HULL" air "$air" record "$dir/walk.rec" > "$dir/record.out" 2>&1 && told="$told recorded"
(cd / && timeout -k 2 420 "$HULL" run -f "$dir/sta.conf" > "$dir/sta.out" 2>&1) &
sta=$!

# The guest's clock, read as its line arrives, for a record with no marks.
tries=0
until grep -q '^clock=' "$dir/sta.out" 2> /dev/null || [ "$tries" -ge 600 ]; do
	sleep 0.2
	tries=$((tries + 1))
done
echo "host_clock=$(now)" >> "$dir/times"
echo "guest_$(grep -m1 '^clock=' "$dir/sta.out")" >> "$dir/times"
# Each decision the station logs, marked in the record as it is read, with
# the guest's clock it was logged by: the record's marks line its clock up
# with the air's.
tail -n +1 -s 0.2 --pid="$sta" -F "$dir/sta.out" 2> /dev/null | while IFS= read -r line; do
	case "$line" in
		"d "*) "$HULL" air "$air" mark "$who ${line#d }" > /dev/null 2>&1 ;;
	esac
done &
marking=$!
wait $sta
wait $marking
# What each channel carried and dropped, the access points still on the air.
"$HULL" air "$air" channels > "$dir/channels" 2>&1
"$HULL" air "$air" record stop >> "$dir/record.out" 2>&1
wait $ap1
wait $ap2
echo "bssid1=$(sed -n 's/^bssid=//p' "$dir/ap1.out" | head -1)" >> "$dir/times"
echo "bssid2=$(sed -n 's/^bssid=//p' "$dir/ap2.out" | head -1)" >> "$dir/times"

result=0
if [ "$told" != "air recorded" ]; then
	echo "air-walk: $who seed $seed: FAIL: the air was not set up: $told"
	sed 's/^/    /' "$dir/air.out" "$dir/record.out" | head -20
	tail -20 "$dir/sta.out" | sed 's/^/    sta: /'
	exit 1
fi
python3 -I "$here/analyse.py" "$dir" "$roam_after" "$gap" "$due" > "$dir/verdict" || result=1
sed "s/^/air-walk: $who seed $seed: /" "$dir/verdict"
if [ "$result" -ne 0 ]; then
	sed "s/^/air-walk: $who seed $seed: decision /" "$dir/decisions" 2> /dev/null
	sed "s/^/air-walk: $who seed $seed: channels: /" "$dir/channels"
	grep '^event: ' "$dir/sta.out" | sed "s/^/air-walk: $who seed $seed: /"
fi
exit $result
