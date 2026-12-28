#!/bin/sh
# udhcpc's script for lanhost.sh: the lease taken, and what it offered kept
# in /tmp/lease for lanhost.sh to judge.
#
# HOW IT STOPS: a fixed list of steps, once per event.
case "$1" in
bound|renew)
	ip addr add "$ip/${mask:-24}" dev "$interface"
	for r in $router; do
		ip route replace default via "$r" dev "$interface"
		break
	done
	set -- $router
	r=$1
	set -- $dns
	printf 'ip=%s\nrouter=%s\ndns=%s\n' "$ip" "$r" "$1" > /tmp/lease
	;;
esac
exit 0
