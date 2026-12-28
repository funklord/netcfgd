#!/bin/sh
# On the LinkIt, after switch.sh: netcfgd as the router, in OpenWrt's place, a
# machine on each side of it (project.md 10.1092). OpenWrt's network, dnsmasq,
# odhcpd and firewall stopped, netcfgd's package installed and started by its
# procd script, given the switch, a LAN with a DHCP server and DNS, and a WAN
# by DHCP with NAT:
#
#   port 0  hull's NAT, which carried the payload in; in no VLAN here
#   port 1  lanbox.sh's machine, the LAN's host: VLAN 1, `lan`
#   port 2  wanbox.sh's machine, the ISP: VLAN 2, `wan`
#
#     sh router.sh up      the router made; reports between ROUTER-BEGIN and
#                          ROUTER-END, then waits for drive.py to ask the LAN
#                          host and watch the ports
#     sh router.sh down    netcfgd stopped and removed, OpenWrt's services and
#                          switch put back for guest.sh
#
# /payload/break, where the run was asked to break something on purpose (a
# control: LINKIT_BREAK in run.sh), names what is left out of the file.
#
# HOW IT STOPS: a fixed list of steps; each wait counts its seconds.
out=/verdict/router
failed=0
say() { echo "$*" >> "$out"; }
miss() { failed=1; say "missed: $1 line $2"; }

if [ "$1" = down ]; then
	/etc/init.d/netcfgd stop
	apk del netcfgd > /dev/null 2>&1
	ip link del lan 2>/dev/null
	ip link del wan 2>/dev/null
	for table in $(nft list tables 2>/dev/null | awk '/netcfgd/ { print $2 " " $3 }' | tr ' ' ':'); do
		nft delete table "${table%%:*}" "${table#*:}" 2>/dev/null
	done
	rm -f /etc/netcfgd/netcfgd.conf
	[ -s /tmp/resolv.link ] && ln -sf "$(cat /tmp/resolv.link)" /etc/resolv.conf
	dev=$(uci -q get network.@switch[0].name)
	swconfig dev "$dev" set reset 1
	swconfig dev "$dev" load network
	for s in network dnsmasq odhcpd firewall; do /etc/init.d/$s start > /dev/null 2>&1; done
	n=0
	until ip addr show br-lan 2>/dev/null | grep -q inet || [ $n -ge 60 ]; do sleep 1; n=$((n + 1)); done
	echo "router: put back after $n s: $(apk info -e netcfgd 2>/dev/null | wc -l) installed," \
		"br-lan $(ip -4 addr show br-lan 2>/dev/null | grep -o 'inet [0-9./]*')"
	exit 0
fi

: > "$out"
report() {
	if [ "$failed" -ne 0 ]; then
		logread 2>/dev/null | grep -i 'netcfgd\|dnsmasq' | tail -12 | sed 's/^/  log: /' >> "$out"
		say "VERDICT bad"
	else
		say "VERDICT ok"
	fi
	echo ROUTER-BEGIN
	cat "$out"
	echo ROUTER-END
}
broken=$(cat /payload/break 2>/dev/null)
dev=$(uci -q get network.@switch[0].name)

if command -v apk > /dev/null; then
	installed="apk: $(apk add --allow-untrusted --no-network --force-non-repository /payload/netcfgd.apk 2>&1 |
		grep -v WARNING | tr '\n' ';')"
else
	# OpenWrt 24.10, which has opkg: the program and its procd script by
	# hand, where the package would put them.
	cp /payload/netcfgd /usr/sbin/netcfgd && ln -sf ../sbin/netcfgd /usr/bin/ncfg &&
		cp /repo/packaging/procd/netcfgd /etc/init.d/netcfgd &&
		chmod 755 /usr/sbin/netcfgd /etc/init.d/netcfgd &&
		installed="by hand: $(/usr/sbin/netcfgd --version 2>&1 | head -1)" ||
		installed="by hand: failed"
fi
# OpenWrt's own stopped, and its dnsmasq until it stays stopped: stopped once
# beside the others, it was running again by netcfgd's start and held port 53
# on the LAN, so netcfgd's forwarder there ran without its DNS ("forwarder
# off", 10.827) and every name was the stock one's "no such name".
stock() { ps w | grep -c '[/]usr/sbin/dnsmasq -C /var/etc/dnsmasq'; }
for s in network dnsmasq odhcpd firewall; do /etc/init.d/$s stop > /dev/null 2>&1; done
n=0
until [ "$(stock)" = 0 ] && sleep 5 && [ "$(stock)" = 0 ] || [ $n -ge 6 ]; do
	/etc/init.d/dnsmasq stop > /dev/null 2>&1
	sleep 2
	n=$((n + 1))
done
say "OpenWrt $(. /etc/openwrt_release; echo "$DISTRIB_RELEASE"): $installed; network, dnsmasq, odhcpd and" \
	"firewall stopped, dnsmasq $n time(s) again, $(stock) stock dnsmasq left"
[ "$(stock)" = 0 ] || miss router.sh "$LINENO"
# OpenWrt's link, for `down` to put back over the file netcfgd writes.
readlink /etc/resolv.conf > /tmp/resolv.link

# The router's file, hal9001's of 2026-12-28 with the WAN on port 2: what a
# person writes for a router of two VLANs on the switch's CPU port. And the
# WAN's lease's name servers taken (`dns { }`) into /etc/resolv.conf, which
# netcfgd owns here: the LAN's forwarder asks what that file names, and with
# OpenWrt's dnsmasq stopped nothing else puts the WAN's servers there.
vlans='"1: 1 3 4 6t", "2: 2 6t"'
nat='nat        = "ipv4"'
server='dhcp_server {
		range       = "192.168.7.50-192.168.7.59"
		lease       = 3600
		dns_forward = true
	}'
case "$broken" in
nat) nat='' ;;
dhcp) server='' ;;
dns) server=$(echo "$server" | sed 's/dns_forward = true/dns_forward = false/') ;;
vlan) vlans='"1: 1 2 3 4 6t", "2: 2 6t"' ;;
esac
mkdir -p /etc/netcfgd
cat > /etc/netcfgd/netcfgd.conf <<EOF
global {
	dns { mode = "write_resolv_conf" }
}
swconfig "$dev" {
	vlans = [$vlans]
}
device lan {
	vlan { parent = "eth0"; id = 1 }
}
device wan {
	vlan { parent = "eth0"; id = 2 }
}
interface wan {
	config     = "dhcp"
	forwarding = true
	$nat
	dns        { }
}
interface lan {
	config     = "192.168.7.1/24"
	forwarding = true
	$server
}
EOF
[ -n "$broken" ] && say "broken on purpose: $broken"
/etc/init.d/netcfgd start

n=0
until ip -4 addr show dev wan 2>/dev/null | grep -q 'inet 198\.51\.100\.' || [ $n -ge 600 ]; do sleep 1; n=$((n + 1)); done
wan=$(ip -4 -o addr show dev wan 2>/dev/null | grep -o 'inet [0-9.]*' | cut -d' ' -f2)
lan=$(ip -4 -o addr show dev lan 2>/dev/null | grep -o 'inet [0-9./]*' | cut -d' ' -f2)
say "after $n s: wan '$wan' leased by udhcpc, lan '$lan'"
case "$wan" in
198.51.100.5[0-9]) ;;
*) miss router.sh "$LINENO" ;;
esac
[ "$lan" = 192.168.7.1/24 ] || miss router.sh "$LINENO"
# Once the WAN has its lease and its servers, which change the plan again.
n=0
until /usr/bin/ncfg plan 2>&1 | grep -q 'nothing to do' || [ $n -ge 600 ]; do sleep 1; n=$((n + 1)); done
planned=$(/usr/bin/ncfg plan 2>&1 | grep -c 'nothing to do')
say "a plan $n s after it: $planned 'nothing to do'"
[ "$planned" = 1 ] || {
	miss router.sh "$LINENO"
	/usr/bin/ncfg plan 2>&1 | head -8 | sed 's/^/  plan: /' >> "$out"
}
ports=$(for v in 1 2; do printf '%s; ' "vlan $v '$(swconfig dev "$dev" vlan $v get ports 2>/dev/null | sed 's/ *$//')'"; done)
say "the switch: $ports"
forwarder=$(sed -n 's/^# forwarder off: //p' /run/netcfgd/dhcp-server/lan.conf 2>/dev/null)
say "the LAN's forwarder: ${forwarder:-on}; /etc/resolv.conf: $(grep -h '^nameserver' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
# Started while /etc/resolv.conf was OpenWrt's link, the forwarder is
# restarted once the WAN's servers stand in its place (10.1092).
say "  the log's lines of a restart for its upstream: $(logread 2>/dev/null | grep -c 'dhcp_server upstream');" \
	"its file names $(grep -c '^# upstream through a link' /run/netcfgd/dhcp-server/lan.conf 2>/dev/null) link"
[ -z "$forwarder" ] || miss router.sh "$LINENO"
[ "$(stock)" = 0 ] || { say "a stock dnsmasq is running again"; miss router.sh "$LINENO"; }
# The address for drive.py's checks of what each port put out.
echo "WAN-ADDRESS $wan"
report
