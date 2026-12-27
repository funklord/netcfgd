#!/bin/sh
# One access point of tests/hull/air-pmksa/run.sh, the network `house`, on an
# air of hull's. WAY `sae`: hostapd with SAE alone, by either way of finding
# the password element, protected management frames required, as a WPA3 home
# network is, its PMKSA cache hostapd's default. WAY `eap`: netcfgd's own
# access point by `wifi { radius { } }` -- which keeps hostapd's PMKSA cache,
# where a `login` one turns it off (project.md, "PMKSA caching") -- asking a
# RADIUS server on the same machine, hostapd's own with no radio, TTLS and
# PAP, by the host's throwaway certificates (tests/hull/station/certs.sh).
#
#     sh /payload/ap.sh CHANNEL SECONDS WAY
#
# Told by run.sh through files in /out, as what the station does says when:
# `deauth.NAME`, the station it holds is sent away, which leaves both sides'
# PMKSA standing; `restart.NAME`, its hostapd is stopped and started again,
# which leaves it none; `end`, it is over. Its address first, and at the end
# what it holds; hostapd's debug log (SAE) and the RADIUS server's (802.1X) to
# /out, where run.sh reads them.
#
# HOW IT STOPS: at `end`, or after SECONDS by the guest's clock; every hostapd
# goes with the machine, and each wait for a socket is a count.
set -u
channel=$1
seconds=$2
way=$3
name=$(hostname)
exec > "/out/$name" 2>&1
work=/tmp/ap
mkdir -p "$work/etc/secrets" "$work/run" "$work/as"
start=$(date +%s)
echo "bssid=$(cat /sys/class/net/wlan0/address)"
ip link set lo up

if [ "$way" = sae ]; then
	ctrl=$work/ctrl
	cat > "$work/hostapd.conf" <<CONF
interface=wlan0
driver=nl80211
ctrl_interface=$ctrl
ssid=house
hw_mode=g
channel=$channel
wpa=2
wpa_key_mgmt=SAE
sae_password=password123
sae_pwe=2
ieee80211w=2
rsn_pairwise=CCMP
CONF
	serve() { # the log's number
		hostapd -dd -t -B -P "$work/hostapd.pid" -f "/out/$name.hostapd.$1" "$work/hostapd.conf"
	}
	stop() {
		kill "$(cat "$work/hostapd.pid")" 2> /dev/null
	}
else
	ctrl=$work/run/hostapd
	certs=/payload/certs
	secret=s3cret-shared
	printf '127.0.0.1/32 %s\n' "$secret" > "$work/as/clients"
	cat > "$work/as/users" <<'USERS'
* TTLS
"alice" TTLS-PAP "wonderland" [2]
USERS
	cat > "$work/as/hostapd.conf" <<CONF
driver=none
interface=as0
ctrl_interface=$work/as/ctrl
radius_server_clients=$work/as/clients
radius_server_auth_port=18120
eap_server=1
eap_user_file=$work/as/users
ca_cert=$certs/ca.pem
server_cert=$certs/server.pem
private_key=$certs/server.key
CONF
	hostapd -d -t -B -P "$work/as/pid" -f "/out/$name.radius" "$work/as/hostapd.conf"
	printf '%s' "$secret" > "$work/etc/secrets/radius"
	chmod 600 "$work/etc/secrets/radius"
	cat > "$work/etc/netcfgd.conf" <<CONF
interface wlan0 {
	config = "192.168.77.$channel/24"
}

access_point "house" {
	device  = "wlan0"
	ssid    = "686f757365"
	channel = $channel
	wifi {
		radius {
			server = "127.0.0.1"
			port   = 18120
			secret = "@secret:radius"
		}
	}
}
CONF
	serve() {
		NCFG_CONFIG_DIR=$work/etc NCFG_RUN_DIR=$work/run /payload/ncfg apply > "$work/apply.$1" 2>&1
		echo "apply $1 rc=$?"
		echo "rendered: $(grep -E '^(wpa_key_mgmt|ieee80211w|disable_pmksa_caching|auth_server_port)=' \
			"$work/run/hostapd/wlan0.conf" 2> /dev/null | tr '\n' ' ')"
	}
	stop() {
		for pid in $(pidof hostapd); do
			[ "$pid" = "$(cat "$work/as/pid")" ] || kill "$pid"
		done
	}
fi
serve 1
n=0
until [ -S "$ctrl/wlan0" ] || [ "$n" -ge 100 ]; do sleep 0.1; n=$((n + 1)); done
echo "hostapd: $([ -S "$ctrl/wlan0" ] && echo up || echo 'never up')"
did_deauth=""
did_restart=""
while now=$(($(date +%s) - start)); [ "$now" -lt "$seconds" ]; do
	[ -e /out/end ] && break
	if [ -e "/out/deauth.$name" ] && [ -z "$did_deauth" ]; then
		did_deauth=1
		for sta in $(hostapd_cli -p "$ctrl" -i wlan0 list_sta 2> /dev/null); do
			echo "t=$now deauthenticating $sta: $(hostapd_cli -p "$ctrl" -i wlan0 deauthenticate "$sta" 2>&1)"
		done
	fi
	if [ -e "/out/restart.$name" ] && [ -z "$did_restart" ]; then
		did_restart=1
		echo "t=$now pmksa before the restart: $(hostapd_cli -p "$ctrl" -i wlan0 pmksa 2>&1 | tr '\n' ' ')"
		stop
		n=0
		while [ -S "$ctrl/wlan0" ] && [ "$n" -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
		serve 2
		n=0
		until [ -S "$ctrl/wlan0" ] || [ "$n" -ge 100 ]; do sleep 0.1; n=$((n + 1)); done
		echo "t=$(($(date +%s) - start)) restarted: $([ -S "$ctrl/wlan0" ] && echo up || echo 'never up');" \
			"pmksa: $(hostapd_cli -p "$ctrl" -i wlan0 pmksa 2>&1 | tr '\n' ' ')"
	fi
	sleep 0.5
done
echo "stations: $(hostapd_cli -p "$ctrl" -i wlan0 list_sta 2>&1 | tr '\n' ' ')"
echo "pmksa at the end: $(hostapd_cli -p "$ctrl" -i wlan0 pmksa 2>&1 | tr '\n' ' ')"
echo "done"
