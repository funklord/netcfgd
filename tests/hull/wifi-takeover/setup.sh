#!/bin/sh
# The laptop as it runs today: on the wifi network `Home Net` by NetworkManager,
# with a cable port and no cable. Sourced by payload.sh, or run by hand.
#
# HOW IT STOPS: every wait is bounded.
PATH=/usr/sbin:/sbin:/usr/bin:/bin
waitfor() { n=0; while ! eval "$1" >/dev/null 2>&1 && [ "$n" -lt "$(($2 * 2))" ]; do sleep 0.5; n=$((n + 1)); done; eval "$1" >/dev/null 2>&1; }
systemd=
# By what /sbin/init is, since this may run before systemd has said it is there.
case "$(readlink -f /sbin/init)" in */systemd) systemd=yes ;; esac
# Whether NetworkManager or netcfgd runs, in systemd's word for it.
runs() {
	if [ -n "$systemd" ]; then systemctl is-active "$1"; else
		pgrep -x "$1" > /dev/null && echo active || echo inactive
	fi
}
if [ -n "$systemd" ]; then
	waitfor 'systemctl is-system-running | grep -qE "running|degraded"' 120
else
	waitfor '[ "$(runlevel 2>/dev/null | cut -d" " -f2)" = 2 ]' 180
fi
modprobe mac80211_hwsim radios=3
waitfor '[ "$(ls -d /sys/class/net/*/phy80211 | wc -l)" = 3 ]' 10
radios=$(for p in /sys/class/net/*/phy80211; do basename "${p%/phy80211}"; done | sort -V)
wifi=$(echo "$radios" | sed -n 1p)
ap=$(echo "$radios" | sed -n 2p)
# The access point, in a namespace: its address is not this machine's.
ip netns add air
iw phy "$(cat "/sys/class/net/$ap/phy80211/name")" set netns name air
ip netns exec air ip link set lo up
ip netns exec air ip addr add 192.0.2.1/24 dev "$ap"
cat > /tmp/hostapd.conf <<CONF
interface=$ap
ssid=Home Net
hw_mode=g
channel=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=correct horse
CONF
ip netns exec air hostapd -B /tmp/hostapd.conf > /tmp/hostapd.log 2>&1
ip netns exec air dnsmasq --interface="$ap" --bind-interfaces --dhcp-authoritative --no-resolv --no-hosts \
	--dhcp-range=192.0.2.100,192.0.2.150,255.255.255.0,1h --dhcp-option=option:router,192.0.2.1 \
	--address=/example.net/192.0.2.1 --address=/provider.example/198.18.0.1 --dhcp-leasefile=/tmp/leases --pid-file=/tmp/dnsmasq.pid
# Another network, for later: `Cafe`, open only to whoever knows its passphrase.
cafe=$(echo "$radios" | sed -n 3p)
iw phy "$(cat "/sys/class/net/$cafe/phy80211/name")" set netns name air
ip netns exec air ip addr add 203.0.113.1/24 dev "$cafe"
sed "s/^interface=.*/interface=$cafe/; s/^ssid=.*/ssid=Cafe/; s/^channel=.*/channel=6/; s/^wpa_passphrase=.*/wpa_passphrase=flat white/" \
	/tmp/hostapd.conf > /tmp/cafe.conf
ip netns exec air hostapd -B /tmp/cafe.conf > /tmp/cafe.log 2>&1
ip netns exec air dnsmasq --interface="$cafe" --except-interface=lo --bind-interfaces --dhcp-authoritative --no-resolv --no-hosts \
	--dhcp-range=203.0.113.100,203.0.113.150,255.255.255.0,1h --dhcp-option=option:router,203.0.113.1 \
	--address=/example.net/203.0.113.1 --address=/provider.example/198.18.0.1 --dhcp-leasefile=/tmp/cafe.leases --pid-file=/tmp/cafe.pid
# And a VPN's provider behind both, with the file it hands out: everything through
# it, by a server that has a name.
modprobe wireguard
(
	umask 077
	cd /tmp
	for one in server laptop; do wg genkey > $one.key; wg pubkey < $one.key > $one.pub; done
	printf '[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32, fd09::2/128\nDNS = 10.9.0.1\n' \
		"$(cat laptop.key)" > /root/office.conf
	printf '[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.provider.example:51820\n' \
		"$(cat server.pub)" >> /root/office.conf
)
ip netns exec air ip addr add 198.18.0.1/32 dev lo
ip netns exec air ip link add provider type wireguard
ip netns exec air wg set provider private-key /tmp/server.key listen-port 51820 \
	peer "$(cat /tmp/laptop.pub)" allowed-ips 10.9.0.2/32,fd09::2/128
ip netns exec air ip addr add 10.9.0.1/24 dev provider
ip netns exec air ip link set provider up
ip netns exec air dnsmasq --listen-address=10.9.0.1 --bind-interfaces --no-resolv --no-hosts \
	--address=/office.example/10.9.0.1 --pid-file=/tmp/vpn.pid
cable=$(for p in /sys/class/net/*/device; do basename "${p%/device}"; done | grep -v "^wlan" | sort -V | head -1)
rm -f /etc/resolv.conf
printf '[main]\nplugins=keyfile\n[keyfile]\nunmanaged-devices=none\n' > /etc/NetworkManager/conf.d/10-managed.conf
if [ -n "$systemd" ]; then
	systemctl unmask NetworkManager
	systemctl enable --now NetworkManager
else
	update-rc.d network-manager enable
	/etc/init.d/network-manager start
fi
waitfor 'nmcli -t -f SSID dev wifi list --rescan yes | grep -qx "Home Net"' 60
nmcli dev wifi connect "Home Net" password "correct horse"
