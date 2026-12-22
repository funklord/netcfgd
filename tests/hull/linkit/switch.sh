#!/bin/sh
# On the LinkIt: the switch's VLANs are loaded when netcfgd starts (project.md
# 10.1093), as OpenWrt's `network` service loads them and netcfgd's selection
# disables it. A router's own: vlan 1 the LAN on ports 0 2 3 4, vlan 2 the WAN
# on port 1, the CPU tagged in both. Then the switch as a boot leaves it with
# `network` disabled, which is the driver's: every port in one vlan. Then
# netcfgd's init script, started alone, and the switch read back.
#
# Then netcfgd's own `swconfig` block (10.1094), set and read back, and by
# traffic: lanbox.sh's machine on port 1 answers on the LAN with the switch as
# a boot leaves it, and after netcfgd's table on VLAN 3 and not on the LAN.
#
# Puts everything back for guest.sh -- the package removed, the network file
# and the switch as they were -- and reports between SWITCH-BEGIN and
# SWITCH-END on the console.
#
# HOW IT STOPS: a fixed list of steps; the one wait counts its seconds.
out=/verdict/switch
: > "$out"
say() { echo "$*" >> "$out"; }
# Whether the machine on port 1 answers ADDRESS within SECONDS tries.
reaches() {
	tries=0
	until ping -c 1 -W 1 "$1" > /dev/null 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt "$2" ] || return 1
	done
	return 0
}
failed=0
miss() { failed=1; say "missed: $1 line $2"; }
report() {
	if [ "$failed" -ne 0 ]; then say "VERDICT bad"; else say "VERDICT ok"; fi
	echo SWITCH-BEGIN
	cat "$out"
	echo SWITCH-END
}

dev=$(uci -q get network.@switch[0].name)
if ! command -v swconfig > /dev/null || [ -z "$dev" ]; then
	failed=1
	say "no swconfig, or no switch in /etc/config/network: $(command -v swconfig) '$dev'"
	report
	exit 0
fi
cp /etc/config/network /tmp/network.before

uci set network.@switch[0].enable_vlan=1
for vlan in "1 0 2 3 4 6t" "2 1 6t"; do
	section=$(uci add network switch_vlan)
	uci set "network.$section.device=$dev"
	uci set "network.$section.vlan=${vlan%% *}"
	uci set "network.$section.ports=${vlan#* }"
done
uci commit network

swconfig dev "$dev" set reset 1
swconfig dev "$dev" set apply
say "after a reset, as a boot leaves it: enable_vlan $(swconfig dev "$dev" get enable_vlan)," \
	"vlan 2 holds '$(swconfig dev "$dev" vlan 2 get ports 2>/dev/null)'"
[ "$(swconfig dev "$dev" get enable_vlan)" = 0 ] || miss switch.sh "$LINENO"
# The hazard itself, by traffic: the WAN port's machine is in the LAN.
if reaches 192.168.1.50 60; then
	say "with the switch as a boot leaves it, port 1 is in the LAN: 192.168.1.50 answers on br-lan"
else
	say "with the switch as a boot leaves it, 192.168.1.50 on port 1 did not answer on br-lan"
	miss switch.sh "$LINENO"
fi

installed=$(apk add --allow-untrusted --no-network --force-non-repository /payload/netcfgd.apk 2>&1 |
	grep -v WARNING | tr '\n' ';')
say "apk: $installed"
mkdir -p /etc/netcfgd
[ -e /etc/netcfgd/netcfgd.conf ] || : > /etc/netcfgd/netcfgd.conf
/etc/init.d/netcfgd start
n=0
until [ -n "$(pidof netcfgd)" ] || [ $n -gt 20 ]; do
	sleep 1
	n=$((n + 1))
done
# swconfig ends a port list with a space.
lan=$(swconfig dev "$dev" vlan 1 get ports 2>/dev/null | sed 's/ *$//')
wan=$(swconfig dev "$dev" vlan 2 get ports 2>/dev/null | sed 's/ *$//')
say "netcfgd started, $(pidof netcfgd | wc -w) process(es): enable_vlan" \
	"$(swconfig dev "$dev" get enable_vlan), vlan 1 '$lan', vlan 2 '$wan'"
[ "$(swconfig dev "$dev" get enable_vlan)" = 1 ] || miss switch.sh "$LINENO"
[ "$lan" = "0 2 3 4 6t" ] || miss switch.sh "$LINENO"
[ "$wan" = "1 6t" ] || miss switch.sh "$LINENO"

# netcfgd's own block for the switch, unlike OpenWrt's file (10.1094): the LAN
# without port 2, and a third VLAN for ports 1 and 2. It is the whole table, so
# vlan 2, which only OpenWrt's file names, is cleared.
printf 'swconfig "%s" {\n\tvlans = ["1: 0 3 4 6t", "3: 1 2 6t"]\n}\ndevice lan3 {\n\tvlan { parent = "eth0"; id = 3 }\n}\ninterface lan3 {\n\tconfig = "192.168.33.1/24"\n}\n' \
	"$dev" > /etc/netcfgd/netcfgd.conf
/usr/bin/ncfg reload > /tmp/reload.out 2>&1
n=0
until [ "$(swconfig dev "$dev" vlan 3 get ports 2>/dev/null | sed 's/ *$//')" = "1 2 6t" ] || [ $n -gt 30 ]; do
	sleep 1
	n=$((n + 1))
done
lan=$(swconfig dev "$dev" vlan 1 get ports 2>/dev/null | sed 's/ *$//')
wan=$(swconfig dev "$dev" vlan 2 get ports 2>/dev/null | sed 's/ *$//')
third=$(swconfig dev "$dev" vlan 3 get ports 2>/dev/null | sed 's/ *$//')
say "netcfgd's block after $n s: enable_vlan $(swconfig dev "$dev" get enable_vlan), vlan 1 '$lan'," \
	"vlan 2 '$wan', vlan 3 '$third'; reload said: $(head -c 200 /tmp/reload.out | tr '\n' ' ')"
[ "$(swconfig dev "$dev" get enable_vlan)" = 1 ] || miss switch.sh "$LINENO"
[ "$lan" = "0 3 4 6t" ] || miss switch.sh "$LINENO"
[ -z "$wan" ] || miss switch.sh "$LINENO"
[ "$third" = "1 2 6t" ] || miss switch.sh "$LINENO"
recorded=$(cat /run/netcfgd/swconfig/"$dev" 2>/dev/null | tr '\n' ';')
say "the table recorded: $recorded"
[ "$recorded" = "1: 0 3 4 6t;3: 1 2 6t;" ] || miss switch.sh "$LINENO"
plan=$(/usr/bin/ncfg plan 2>&1 | grep -c 'swconfig.set')
say "a plan after it: $plan swconfig.set"
[ "$plan" = 0 ] || miss switch.sh "$LINENO"
# And by traffic: port 1 is in VLAN 3, reached by its tagged device, and not
# in the LAN any more.
if reaches 192.168.33.2 30; then
	say "port 1 answers on VLAN 3, over lan3 ($(ip addr show dev lan3 2>/dev/null | grep -o 'inet [0-9./]*'))"
else
	say "port 1 did not answer on VLAN 3: lan3 $(ip addr show dev lan3 2>&1 | grep -o 'inet [0-9./]*\|does not exist')"
	miss switch.sh "$LINENO"
fi
if reaches 192.168.1.50 3; then
	say "port 1 still answers on the LAN, though no LAN VLAN holds it"
	miss switch.sh "$LINENO"
else
	say "and not on the LAN"
fi

/etc/init.d/netcfgd stop
ip link del lan3 2>/dev/null
apk del netcfgd > /dev/null 2>&1
cp /tmp/network.before /etc/config/network
rm -f /tmp/network.before
swconfig dev "$dev" set reset 1
swconfig dev "$dev" load network
say "put back: $(apk info -e netcfgd 2>/dev/null | wc -l) installed, enable_vlan" \
	"$(swconfig dev "$dev" get enable_vlan)"
report
