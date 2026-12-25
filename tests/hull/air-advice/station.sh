#!/bin/sh
# The station machine of tests/hull/air-advice/run.sh: netcfgd's own station
# (backend = "netcfgd") for the network `roam` on wlan0; a ping across the
# link every 200 ms and a line every 200 ms of what the radio is on, by `iw`,
# each with the guest's clock; the radio's looks as the kernel says them, by
# `iw event`; then the station's account and the kernel's.
#
#     sh /payload/station.sh SECONDS
#
# HOW IT STOPS: the sampling loop ends after SECONDS by the guest's clock,
# ping by its own -w, `iw event` by `timeout`, the daemon with the machine.
set -u
seconds=$1
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc/secrets" "$run"
ip link set wlan0 up
printf '%s' correcthorse > "$etc/secrets/roam"
chmod 600 "$etc/secrets/roam"
cat > "$etc/netcfgd.conf" <<'CONF'
device wlan0 {
	wifi { backend = "netcfgd" }
}

interface wlan0 {
}

network "roam" {
	wifi   { psk = "@secret:roam" }
	config = "null"
}
CONF
NCFG_LOG=debug NCFG_LOG_SUBSYSTEM=station NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run \
	/payload/netcfgd > /tmp/daemon.log 2>&1 &
ip addr add 192.168.77.2/24 dev wlan0
end=$(($(date +%s) + seconds))
timeout "$seconds" iw event -t > /tmp/events.log 2>&1 &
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
grep 'packets transmitted' /tmp/ping.log | sed 's/^/ping: /'
echo "address: $(cat /sys/class/net/wlan0/address)"
dmesg 2> /dev/null | grep -E 'wlan0: (RX (Re)?[Aa]ssocResp|authenticate with|associate with|authenticated|disconnect from|deauthenticating)' |
	sed 's/^/kernel: /'
sed 's/^/event: /' /tmp/events.log
sed 's/^/station log: /' "$run"/station/wlan0.log 2> /dev/null
echo "done"
