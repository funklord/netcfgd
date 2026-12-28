#!/bin/sh
# The station machine of tests/hull/air-pmksa/run.sh: netcfgd's own station
# (backend = "netcfgd") for the network `house` on wlan0 -- WPA3's SAE, or
# 802.1X by TTLS and PAP -- and a line a second of what the radio is on, by
# `iw`, which is not netcfgd's word for it; then the station's own log; and to
# /out the kernel's events (`iw event -t`), the station's log, each line
# stamped with the guest's clock as hostapd's log is, and each module lookup
# the kernel asked of modprobe, by uptime. With
# CONTROL `off` the daemon, and so the station, runs with
# NCFG_STATION_PMKSA=off: no PMKSA cache.
#
#     sh /payload/station.sh SECONDS WAY CONTROL
#
# HOW IT STOPS: the loop ends at /out/end, which run.sh writes, or after
# SECONDS by the guest's clock; netcfgd, `iw event` and the stamping go with
# the machine; the wait for the log to appear is a count.
set -u
seconds=$1
way=$2
control=$3
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc/secrets" "$run"
if [ "$way" = sae ]; then
	printf '%s' password123 > "$etc/secrets/house"
	cat > "$etc/netcfgd.conf" <<'CONF'
device wlan0 {
	wifi { backend = "netcfgd" }
}

interface wlan0 {
}

network "house" {
	wifi   { psk = "@secret:house"; proto = "wpa3" }
	config = "null"
}
CONF
else
	printf '%s' wonderland > "$etc/secrets/house"
	cat > "$etc/netcfgd.conf" <<'CONF'
device wlan0 {
	wifi { backend = "netcfgd" }
}

interface wlan0 {
}

network "house" {
	wifi {
		eap                 = "ttls"
		identity            = "alice"
		anonymous_identity  = "anonymous@example.test"
		password            = "@secret:house"
		ca_cert             = "/payload/certs/ca.pem"
		domain_suffix_match = "radius.example.test"
		phase2              = "auth=PAP"
	}
	config = "null"
}
CONF
fi
chmod 600 "$etc/secrets/house"
ln -sf /payload/netcfgd /tmp/ncfg
# **The kernel's module lookups, each written down as it begins** (10.1141): the
# first keys of a boot have the crypto API ask modprobe for every cipher name it
# has not yet built -- `crypto-ccm(aes)`, then `crypto-ccm(aes)-all`, and so on,
# most for names no module has -- and in a guest each costs 70-140 ms. `read`
# from /proc/uptime is the shell's own, so the wrapper adds one shell's start and
# nothing else to what it times.
cat > /tmp/modprobe <<'WRAP'
#!/bin/sh
read up rest < /proc/uptime
echo "$up $*" >> /out/sta.modprobe
exec /sbin/modprobe "$@"
WRAP
chmod 755 /tmp/modprobe
echo /tmp/modprobe > /proc/sys/kernel/modprobe
ip link set wlan0 up
# The kernel's word for each step, stamped -- the scans, each authentication and
# association with its status, an association's comeback (10.1141) -- and the
# station's log stamped as it is written, read by run.sh and kept for a timeline.
iw event -t -f > /out/sta.iwevent 2>&1 &
( n=0; until [ -e "$run/station/wlan0.log" ] || [ "$n" -ge 600 ]; do sleep 0.05; n=$((n + 1)); done
  tail -F -s 0.02 -n +1 "$run/station/wlan0.log" 2> /dev/null |
	while IFS= read -r l; do printf '%s %s\n' "$(date +%s.%N)" "$l"; done > /out/sta.stamped ) &
if [ "$control" = off ]; then
	NCFG_STATION_PMKSA=off
	export NCFG_STATION_PMKSA
fi
NCFG_LOG=debug NCFG_LOG_SUBSYSTEM=station NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run \
	/payload/netcfgd > /tmp/daemon.log 2>&1 &
echo "address: $(cat /sys/class/net/wlan0/address)"
start=$(date +%s)
while now=$(($(date +%s) - start)); [ "$now" -lt "$seconds" ] && [ ! -e /out/end ]; do
	echo "t=$now $(iw dev wlan0 link | sed -n 's/^Connected to \([0-9a-f:]*\).*/bssid=\1/p; s/.*signal: \(-[0-9]*\) dBm/signal=\1/p' | tr '\n' ' ')"
	sleep 1
done
NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run /tmp/ncfg plan 2>&1 | grep -v "^netcfgd: \[observe\]" | sed "s/^/plan: /" | head -20
sed 's/^/station log: /' "$run"/station/wlan0.log 2> /dev/null
grep -iE 'pmksa|keys agreed|joins |joined|not joined|trying again' /tmp/daemon.log | sed 's/^/daemon: /' | head -80
echo "done"
