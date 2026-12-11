#!/bin/sh
# From this box: which of ADDRESS's ports let a packet through. One that
# answers or refuses is through; one that stays silent is dropped.
#
# HOW IT STOPS: two seconds a port.
PATH=/usr/sbin:/sbin:/usr/bin:/bin
address=$1
shift
for port in "$@"; do
	said=$(nc -vz -w 2 "$address" "$port" 2>&1)
	case "$said" in
	*succeeded* | *refused*) printf '%s ' "$port" ;;
	esac
done
echo
