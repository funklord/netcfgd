#!/bin/sh
# One access point of tests/hull/air-ft/run.sh: netcfgd's own, the network
# `roam` with `fast_roaming = true` and `proto = "wpa2"`, which hostapd offers
# as FT-PSK beside WPA2's passphrase (doc/journal.md 10.587) and no SAE: with
# SAE offered the station holds by it, and its roam is a join afresh until
# FT-SAE is its own (project.md 10.1112). Says its address and what netcfgd
# rendered, then every second the stations hostapd holds, while it changes.
#
#     sh /payload/ap.sh CHANNEL SECONDS
#
# HOW IT STOPS: the watch ends after SECONDS by the guest's clock; hostapd
# goes with the machine.
set -u
channel=$1
seconds=$2
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc/secrets" "$run"
printf '%s' correcthorse > "$etc/secrets/roam"
chmod 600 "$etc/secrets/roam"
cat > "$etc/netcfgd.conf" <<CONF
interface wlan0 {
	config = "192.168.77.1/24"
}

access_point "roam" {
	device = "wlan0"
	ssid = "726f616d"
	channel = $channel
	fast_roaming = true
	wifi { psk = "@secret:roam"; proto = "wpa2" }
}
CONF
echo "bssid=$(cat /sys/class/net/wlan0/address)"
NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /payload/ncfg apply > /tmp/apply.log 2>&1
echo "apply rc=$?"
echo "rendered: $(grep -E '^(wpa_key_mgmt|mobility_domain|nas_identifier|ft_psk_generate_local|ft_over_ds)=' \
	"$run/hostapd/wlan0.conf" 2> /dev/null | tr '\n' ' ')"
end=$(($(date +%s) + seconds))
last=""
while [ "$(date +%s)" -lt "$end" ]; do
	now=$(hostapd_cli -p "$run/hostapd" -i wlan0 all_sta 2> /dev/null |
		grep -E '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$|^flags=|^AKMSuiteSelector=' | tr '\n' ' ')
	if [ "$now" != "$last" ]; then
		echo "sta $(date +%s.%N) ${now:-none}"
		last=$now
	fi
	sleep 1
done
tail -n 30 "$run/hostapd/wlan0.log" 2> /dev/null | sed 's/^/hostapd: /'
