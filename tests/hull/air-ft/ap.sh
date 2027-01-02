#!/bin/sh
# One access point of tests/hull/air-ft/run.sh: netcfgd's own, the network
# `roam` with `fast_roaming = true`. WAY `psk`: `proto = "wpa2"`, which hostapd
# offers as FT-PSK beside WPA2's passphrase (doc/journal.md 10.587), each
# access point deriving its keys alone (project.md 10.1112). WAY `sae`:
# netcfgd's own default, `wpa2+wpa3`, with a `roaming_key`, offered as FT-SAE
# beside SAE, FT-PSK and WPA2 (10.1113) -- FT-SAE's keys travel between the
# access points, so the radio is bridged with the wire to the other, and the
# bridge holds 192.168.77.HOST. WAY `eap` is bridged likewise, a `radius` access
# point offered as FT-EAP (10.1212), the server a hostapd with no radio on HOST 1,
# its log /out/radius. Says its address and what netcfgd rendered,
# then every second the stations hostapd holds, while it changes; all of it to
# /out/NAME as well, where tests/hull/air-ft/run.sh reads it.
#
#     sh /payload/ap.sh CHANNEL SECONDS [WAY [HOST]]
#
# HOW IT STOPS: the watch ends after SECONDS by the guest's clock; hostapd
# goes with the machine.
set -u
channel=$1
seconds=$2
way=${3:-psk}
host=${4:-1}
exec > "/out/$(hostname)" 2>&1
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc/secrets" "$run"
printf '%s' correcthorse > "$etc/secrets/roam"
printf '%s' 'a roaming key both access points hold' > "$etc/secrets/roaming"
chmod 600 "$etc/secrets/roam" "$etc/secrets/roaming"
if [ "$way" != psk ]; then
	# The segment's card: under `(network none)` it is eth0, eth1 being up already as
	# hull's own (measured 2026-12-24, when FT-SAE's keys crossed it: the second access
	# point signed the transition with a PMK-R1 only the first could give it).
	lan=""
	for name in eth0 eth1 eth2 eth3 ens3 enp0s3; do
		if [ -e "/sys/class/net/$name" ]; then lan=$name; break; fi
	done
	echo "links: $(ip -br link | tr '\n' ' ')"
	echo "lan=${lan:-none}"
	login='psk = "@secret:roam"'
	if [ "$way" = eap ]; then
		login='radius { server = "192.168.77.1"; port = 18120; secret = "@secret:radius" }'
		printf '%s' s3cret-shared > "$etc/secrets/radius"
		chmod 600 "$etc/secrets/radius"
	fi
	if [ "$way" = eap ] && [ "$host" = 1 ]; then
		mkdir -p /tmp/as
		printf '0.0.0.0/0 s3cret-shared\n' > /tmp/as/clients
		cat > /tmp/as/users <<'USERS'
* TTLS
"alice" TTLS-PAP "wonderland" [2]
USERS
		cat > /tmp/as/hostapd.conf <<'CONF'
driver=none
interface=as0
ctrl_interface=/tmp/as/ctrl
radius_server_clients=/tmp/as/clients
radius_server_auth_port=18120
eap_server=1
eap_user_file=/tmp/as/users
ca_cert=/payload/certs/ca.pem
server_cert=/payload/certs/server.pem
private_key=/payload/certs/server.key
CONF
		hostapd -d -t -B -P /tmp/as/pid -f /out/radius /tmp/as/hostapd.conf
	fi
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
	device       = "wlan0"
	ssid         = "726f616d"
	channel      = $channel
	fast_roaming = true
	roaming_key  = "@secret:roaming"
	wifi { $login }
}
CONF
else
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
fi
echo "bssid=$(cat /sys/class/net/wlan0/address)"
NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /payload/ncfg apply > /tmp/apply.log 2>&1
echo "apply rc=$?"
echo "rendered: $(grep -E '^(wpa_key_mgmt|ieee80211w|mobility_domain|nas_identifier|ft_psk_generate_local|ft_over_ds|bridge)=' \
	"$run/hostapd/wlan0.conf" 2> /dev/null | tr '\n' ' ')"
end=$(($(date +%s) + seconds))
last=""
held=0
asked=""
while [ "$(date +%s)" -lt "$end" ]; do
	now=$(hostapd_cli -p "$run/hostapd" -i wlan0 all_sta 2> /dev/null |
		grep -E '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$|^flags=|^AKMSuiteSelector=' | tr '\n' ' ')
	if [ "$now" != "$last" ]; then
		echo "sta $(date +%s.%N) ${now:-none}"
		last=$now
	fi
	# A station held ten seconds by the second access point, which it came to by a
	# transition, is asked once to log in again (10.1213), as hostapd does every hour.
	if [ "$way" = eap ] && [ "$host" != 1 ] && [ -z "$asked" ]; then
		case "$now" in *AUTHORIZED*) held=$((held + 1)) ;; *) held=0 ;; esac
		if [ "$held" -ge 10 ]; then
			asked=${now%% *}
			echo "asked $asked to log in again: $(hostapd_cli -p "$run/hostapd" -i wlan0 raw EAPOL_REAUTH "$asked" 2>&1 | tail -n 1)"
		fi
	fi
	sleep 1
done
tail -n 30 "$run/hostapd/wlan0.log" 2> /dev/null | sed 's/^/hostapd: /'
