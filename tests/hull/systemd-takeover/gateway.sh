#!/bin/sh
# A gateway that leases and answers.
#
# HOW IT STOPS: both boxes' verdicts, or fifteen minutes.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
v=/verdict
ip link set lo up
ip link set eth0 up && ip addr add 192.0.2.1/24 dev eth0
dnsmasq --interface=eth0 --bind-interfaces --dhcp-authoritative --no-resolv --no-hosts \
	--dhcp-range=192.0.2.100,192.0.2.150,255.255.255.0,1h --dhcp-option=option:router,192.0.2.1 \
	--address=/example.net/192.0.2.1 --dhcp-leasefile=/tmp/leases --pid-file=/tmp/dnsmasq.pid \
	--log-dhcp --log-facility=$v/gateway.log
n=0
while [ "$(grep -l '^VERDICT' $v/desk $v/server 2>/dev/null | wc -l)" != 2 ] && [ "$n" -lt 900 ]; do
	sleep 1
	n=$((n + 1))
done
# Each lease with the identifier its client gave, for whoever reads the run.
cp /tmp/leases "$v/gateway.leases" 2> /dev/null
