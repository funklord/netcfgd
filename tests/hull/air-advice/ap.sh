#!/bin/sh
# One access point of tests/hull/air-advice/run.sh: netcfgd's own, the network
# `roam`, offering 802.11v's BSS transition (`bss_transition=1`, rendered
# for `neighbour_reports` and for `fast_roaming`). WAY says which:
#
#   ft      netcfgd's defaults, `wpa2+wpa3` with a `roaming_key` and
#           `neighbour_reports`: FT-SAE, management frames protected, the
#           radio bridged with the wire to the other access point, which FT's
#           keys cross (as tests/hull/air-ft/ap.sh's `sae`)
#   plain   `proto = "wpa2"` with `neighbour_reports` and no fast roaming: a
#           move is a join afresh
#   full    `proto = "wpa2"` with fast roaming and no `neighbour_reports`:
#           FT-PSK, and no neighbour report, so a roam's look is on every
#           channel -- 802.11k's control (10.1131)
#   5ghz    as `plain`; on a channel of 5 GHz, SE's domain (10.1131)
#   5ghz-full  as `full`, on 5 GHz likewise: its control
#
# On a channel of 5 GHz the machine's kernel is set to SE's domain, its
# regulatory database read again first (`iw reg reload`): its try at boot came
# before the root was mounted and left the world's, where hostapd may not
# begin there (10.1127, as tests/hull/air-walk/run.sh does).
#
# Where they offer neighbour reports the access points tell each other's
# hostapd of the other, by what each hostapd says of itself (SHOW_NEIGHBOR),
# through the shared volume: what a station asking is told (10.1131). The
# first, ASKS=1, is the one that asks the station to move: once the station
# has held it for 8 s, a BSS transition management request naming an access
# point nobody hears, which it must refuse, then 15 s later one naming the
# second with disassociation imminent, which it must accept and follow.
# hostapd's events (BSS-TM-RESP) go to /out/NAME-events by its control
# socket. Every second the stations hostapd holds, while they change; all of
# it to /out/NAME, where run.sh reads it.
#
#     sh /payload/ap.sh CHANNEL SECONDS WAY HOST ASKS OTHER
#
# HOW IT STOPS: the watch ends after SECONDS by the guest's clock; the event
# follower and every wait for the other's files are under `timeout`, or
# counted; hostapd goes with the machine.
set -u
channel=$1
seconds=$2
way=$3
host=$4
asks=$5
other=$6
name=$(hostname)
exec > "/out/$name" 2>&1
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc/secrets" "$run"
printf '%s' correcthorse > "$etc/secrets/roam"
printf '%s' 'a roaming key both access points hold' > "$etc/secrets/roaming"
chmod 600 "$etc/secrets/roam" "$etc/secrets/roaming"
regdom=""
if [ "$channel" -ge 32 ]; then
	iw reg reload
	sleep 1
	iw reg set SE
	tries=0
	until iw reg get | grep -q 'country SE' || [ "$tries" -ge 20 ]; do
		sleep 0.5
		tries=$((tries + 1))
	done
	echo "domain: $(iw reg get | grep -m1 '^country')"
	regdom='regdom = "SE"'
fi
reports="neighbour_reports = true"
case "$way" in
ft)
	lan=""
	for card in eth0 eth1 eth2 eth3 ens3 enp0s3; do
		if [ -e "/sys/class/net/$card" ]; then lan=$card; break; fi
	done
	echo "lan=${lan:-none}"
	cat > "$etc/netcfgd.conf" <<CONF
device br0 {
	bridge { members = ["wlan0", "$lan"] }
}
interface br0 {
	config = "192.168.77.$host/24"
}
interface wlan0 { }
interface $lan { }

access_point "roam" {
	device            = "wlan0"
	ssid              = "726f616d"
	channel           = $channel
	fast_roaming      = true
	roaming_key       = "@secret:roaming"
	neighbour_reports = true
	wifi { psk = "@secret:roam" }
}
CONF
	;;
plain|5ghz)
	cat > "$etc/netcfgd.conf" <<CONF
interface wlan0 {
	config = "192.168.77.1/24"
}

access_point "roam" {
	device            = "wlan0"
	ssid              = "726f616d"
	channel           = $channel
	$reports
	$regdom
	wifi { psk = "@secret:roam"; proto = "wpa2" }
}
CONF
	;;
full|5ghz-full)
	reports=""
	cat > "$etc/netcfgd.conf" <<CONF
interface wlan0 {
	config = "192.168.77.1/24"
}

access_point "roam" {
	device       = "wlan0"
	ssid         = "726f616d"
	channel      = $channel
	fast_roaming = true
	$regdom
	wifi { psk = "@secret:roam"; proto = "wpa2" }
}
CONF
	;;
*)
	echo "ap: the way is ft, plain, full, 5ghz or 5ghz-full, not $way"
	exit 1
	;;
esac
echo "bssid=$(cat /sys/class/net/wlan0/address)"
NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /payload/ncfg apply > /tmp/apply.log 2>&1
echo "apply rc=$?"
echo "rendered: $(grep -E '^(wpa_key_mgmt|ieee80211w|mobility_domain|bss_transition|rrm_neighbor_report|hw_mode|channel|country_code)=' \
	"$run/hostapd/wlan0.conf" 2> /dev/null | tr '\n' ' ')"
cli() {
	hostapd_cli -p "$run/hostapd" -i wlan0 "$@" 2>&1
}
end=$(($(date +%s) + seconds))
timeout "$seconds" hostapd_cli -p "$run/hostapd" -i wlan0 -a /payload/event.sh > /dev/null 2>&1 &
# This one's own neighbour report, for the other; and the other's, given to hostapd.
if [ -n "$reports" ]; then
	tries=0
	while [ "$tries" -lt 30 ]; do
		own=$(cli show_neighbor | grep -i "^$(cat /sys/class/net/wlan0/address)" | head -1)
		[ -n "$own" ] && break
		tries=$((tries + 1))
		sleep 1
	done
	echo "own neighbour: ${own:-none}"
	printf '%s\n' "$own" > "/out/$name-neighbour"
	tries=0
	while [ "$tries" -lt 60 ] && ! [ -s "/out/$other-neighbour" ]; do
		tries=$((tries + 1))
		sleep 1
	done
	theirs=$(cat "/out/$other-neighbour" 2> /dev/null)
	echo "set neighbour: ${theirs:-none}: $(cli set_neighbor $theirs | tr '\n' ' ')"
fi
asked=0
held=""
last=""
while [ "$(date +%s)" -lt "$end" ]; do
	now=$(cli all_sta | grep -E '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$|^flags=|^AKMSuiteSelector=|^ext_capab=' | tr '\n' ' ')
	if [ "$now" != "$last" ]; then
		echo "sta $(date +%s.%N) ${now:-none}"
		last=$now
	fi
	station=$(printf '%s\n' "$now" | grep -o -E '^[0-9a-f]{2}(:[0-9a-f]{2}){5}')
	if [ "$asks" = 1 ] && [ -n "$station" ] && printf '%s' "$now" | grep -q AUTHORIZED; then
		[ -n "$held" ] || held=$(date +%s)
		since=$(($(date +%s) - held))
		other_bssid=$(sed -n 's/^bssid=//p' "/out/$other" | head -1)
		if [ "$asked" = 0 ] && [ "$since" -ge 8 ]; then
			echo "ask $(date +%s.%N) nowhere: $(cli bss_tm_req "$station" \
				neighbor=02:00:00:00:00:99,0x0000008f,81,1,7,0301ff pref=1 | tr '\n' ' ')"
			asked=1
		elif [ "$asked" = 1 ] && [ "$since" -ge 23 ] && [ -n "$other_bssid" ]; then
			echo "ask $(date +%s.%N) to $other_bssid: $(cli bss_tm_req "$station" \
				neighbor="$other_bssid,0x0000008f,81,6,7,0301ff" pref=1 disassoc_imminent=1 \
				disassoc_timer=300 | tr '\n' ' ')"
			asked=2
		fi
	fi
	sleep 1
done
tail -n 20 "$run/hostapd/wlan0.log" 2> /dev/null | sed 's/^/hostapd: /'
