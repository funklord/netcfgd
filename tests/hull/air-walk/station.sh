#!/bin/sh
# The station machine of tests/hull/air-walk/run.sh: a station for the
# network `house` on wlan0, either netcfgd's own (WHO=netcfgd) or
# wpa_supplicant with NetworkManager's background scan (WHO=wpa_supplicant),
# the control. Beside it, a ping across the link every 200 ms and a line every
# 200 ms of what the radio is on, by `iw`, each with the guest's clock; each
# decision the station logs as it logs it, a `d` line with the guest's clock,
# which the host marks in hull's record of the air; then the station's own
# account.
#
#     sh /payload/station.sh WHO SECONDS
#
# HOW IT STOPS: the sampling loop ends after SECONDS by the guest's clock,
# ping by its own -w, the log's follower by `timeout`, the station with the
# machine.
who=$1
seconds=$2
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc/secrets" "$run"
ip link set wlan0 up
case "$who" in
netcfgd)
	printf '%s' password123 > "$etc/secrets/test"
	chmod 600 "$etc/secrets/test"
	cat > "$etc/netcfgd.conf" <<'CONF'
device wlan0 {
	wifi { backend = "netcfgd" }
}

interface wlan0 {
}

network "house" {
	wifi   { psk = "@secret:test" }
	config = "null"
}
CONF
	NCFG_LOG=debug NCFG_LOG_SUBSYSTEM=station NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run \
		/payload/netcfgd > /tmp/daemon.log 2>&1 &
	log=$run/station/wlan0.log
	decisions='joined|looking|other access point|leaving|heard and not|fast transition|failed'
	;;
wpa_supplicant)
	# NetworkManager's own background scan for a network of one SSID
	# (nm-supplicant-config.c): below -70 dBm a scan every 30 s, above it
	# one a day.
	cat > /tmp/w.conf <<'CONF'
ctrl_interface=/run/wpa_supplicant
network={
	ssid="house"
	psk="password123"
	key_mgmt=WPA-PSK
	bgscan="simple:30:-70:86400"
}
CONF
	wpa_supplicant -B -i wlan0 -c /tmp/w.conf -f /tmp/daemon.log -t -d > /dev/null 2>&1
	log=/tmp/daemon.log
	decisions='CTRL-EVENT-(CONNECTED|DISCONNECTED)|bgscan simple: Request|Request association|Skip roam|to roam'
	;;
*)
	echo "station: WHO is netcfgd or wpa_supplicant, not $who"
	exit 1
	;;
esac
ip addr add 192.168.77.2/24 dev wlan0
# Both access points are 192.168.77.1, each on its own; the neighbour entry
# goes with the carrier at a roam, so the ping finds whichever is joined.
# ping gives up after errors of its own before the link is up, so it is
# started again until the end.
end=$(($(date +%s) + seconds))
# The radio's looks, as the kernel says them: whether each began, ended or
# was cut short.
timeout "$seconds" iw event -t > /tmp/events.log 2>&1 &
# Each decision as the station logs it, with the guest's clock as it is read.
timeout "$seconds" tail -n +1 -s 0.2 -F "$log" 2> /dev/null | grep --line-buffered -E "$decisions" |
	while IFS= read -r line; do echo "d $(date +%s.%N) $line"; done &
while left=$((end - $(date +%s))); [ "$left" -gt 0 ]; do
	ping -D -O -n -i 0.2 -W 1 -w "$left" 192.168.77.1
	sleep 0.2
done > /tmp/ping.log 2>&1 &
pinging=$!
echo "clock=$(date +%s.%N)"
while [ "$(date +%s)" -lt "$end" ]; do
	link=$(iw dev wlan0 link | sed -n 's/^Connected to \([0-9a-f:]*\).*/bssid=\1/p; s/.*signal: \(-[0-9]*\) dBm/signal=\1/p' | tr '\n' ' ')
	echo "s $(date +%s.%N) ${link:-none}"
	sleep 0.2
done
wait $pinging
sed -n 's/^\[\([0-9.]*\)\] .*icmp_seq=\([0-9]*\).*time=.*/p \1 \2/p' /tmp/ping.log
grep -c '^PING ' /tmp/ping.log | sed 's/^/ping: started /'
grep 'packets transmitted' /tmp/ping.log | sed 's/^/ping: /'
grep -E 'scan' /tmp/events.log | sed 's/^/event: /'
echo "addresses: $(ip -br addr show dev wlan0) neighbours: $(ip neigh show dev wlan0 | tr '\n' ' ')"
case "$who" in
netcfgd)
	sed 's/^/station log: /' "$run"/station/wlan0.log 2> /dev/null
	tail -20 /tmp/daemon.log | sed 's/^/daemon: /'
	;;
wpa_supplicant)
	grep -E 'CTRL-EVENT-(CONNECTED|DISCONNECTED)|bgscan simple|Request association|need_to_roam|to roam|Considering within-ESS|Skip roam' \
		/tmp/daemon.log | sed 's/^/wpa: /' | head -400
	;;
esac
echo "done"
