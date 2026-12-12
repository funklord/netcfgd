#!/bin/sh
# The house's gateway: the reserved addresses by each box's hardware
# address, a resolver that knows the house's names, and the way out.
#
# HOW IT STOPS: it sleeps an hour at most and the machine ends with it.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
ip link set lo up
ip link set eth0 up && ip addr add 10.0.0.1/16 dev eth0
# "The internet", as far as a name and a ping can tell.
ip link add wan type dummy && ip addr add 203.0.113.1/32 dev wan && ip link set wan up
# Reserved by hardware address, as the gateway does it, so a client that
# starts naming itself differently must still get its own address.
set --
for m in ml350:10.0.0.3 nas:10.0.0.11 backup:10.0.0.15; do
	n=0
	while [ ! -s "/verdict/mac-${m%%:*}" ] && [ "$n" -lt 240 ]; do sleep 0.5; n=$((n + 1)); done
	set -- "$@" "--dhcp-host=$(cat "/verdict/mac-${m%%:*}"),${m##*:},2m"
done
dnsmasq --interface=eth0 --bind-interfaces --dhcp-authoritative --no-resolv --no-hosts \
	--dhcp-range=10.0.1.0,10.0.1.200,255.255.0.0,2m "$@" \
	--dhcp-option=option:router,10.0.0.1 --dhcp-option=option:domain-name,vibes.se \
	--dhcp-leasefile=/tmp/leases --log-dhcp --log-facility=/verdict/router.log \
	--address=/example.net/203.0.113.1 --host-record=dl180g6-01.vibes.se,10.0.0.11 \
	--pid-file=/tmp/dnsmasq.pid
sh /payload/watch.sh 3000
# The far end of one TCP connection ml350 holds through its switch: each line
# it sends is written down with the second it arrived (continuity.sh).
( nc -lk 203.0.113.1 9 | while read -r line; do echo "$(date +%s) $line"; done \
	>> /verdict/held ) &
n=0
while [ ! -e /verdict/stop ] && [ "$n" -lt 3600 ]; do sleep 1; n=$((n + 1)); done
