#!/bin/sh
# The station machine of tests/hull/air-roam/run.sh: netcfgd with its own
# station on wlan0 for the network `house`, and a line a second of what the
# radio is on, by `iw`, which is not netcfgd's word for it. Then netcfgd's own
# account: `ncfg wifi status` and the station's log.
#
# HOW IT STOPS: the loop's count; netcfgd goes with the machine.
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc/secrets" "$run"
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
ln -sf /payload/netcfgd /tmp/ncfg
ip link set wlan0 up
NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /payload/netcfgd > /tmp/daemon.log 2>&1 &
for i in $(seq 1 100); do
	sleep 1
	echo "t=$i $(iw dev wlan0 link | sed -n 's/^Connected to \([0-9a-f:]*\).*/bssid=\1/p; s/.*signal: \(-[0-9]*\) dBm/signal=\1/p' | tr '\n' ' ')"
done
NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /tmp/ncfg plan 2>&1 | grep -v "^netcfgd: \[observe\]" | sed "s/^/plan: /" | head -20
NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /tmp/ncfg status 2>&1 | sed "s/^/ncfg status: /" | head -20
echo "status: $(NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /tmp/ncfg wifi status 2>&1 | tr '\n' ' ')"
sed 's/^/station log: /' "$run"/station/wlan0.log 2>/dev/null
tail -40 /tmp/daemon.log | sed 's/^/daemon: /'
echo "run: $(ls -R "$run" 2>&1 | tr '\n' ' ' | cut -c1-400)"
