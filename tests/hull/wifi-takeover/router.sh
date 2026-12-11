#!/bin/sh
# What is at the other end of the laptop's cable: another network, which
# answers once the cable counts as plugged in (/verdict/cable).
#
# HOW IT STOPS: the laptop's verdict, /verdict/stop, or an hour.
PATH=/usr/sbin:/sbin:/usr/bin:/bin
v=/verdict
over() { [ -e "$v/stop" ] || grep -q '^VERDICT' "$v/laptop" 2>/dev/null || [ "$n" -ge 3600 ]; }
n=0
until [ -e "$v/cable" ] || over; do sleep 1; n=$((n + 1)); done
ip link set lo up
ip link set eth0 up && ip addr add 198.51.100.1/24 dev eth0
dnsmasq --interface=eth0 --bind-interfaces --dhcp-authoritative --no-resolv --no-hosts \
	--dhcp-range=198.51.100.100,198.51.100.150,255.255.255.0,1h --dhcp-option=option:router,198.51.100.1 \
	--address=/example.net/198.51.100.1 --dhcp-leasefile=/tmp/leases --pid-file=/tmp/dnsmasq.pid
until over; do sleep 1; n=$((n + 1)); done
