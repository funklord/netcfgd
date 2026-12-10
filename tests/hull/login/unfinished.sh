#!/bin/bash
# Logins begun and left there, as whoever stands by the access point can:
# each an EAP name to the host's own FreeRADIUS, whose TTLS offer nobody
# answers. Run by payload.sh, with bash for its /dev/udp.
#
#     unfinished.sh make DIR SECRET FIRST COUNT   ; the packets, one a file
#     unfinished.sh send DIR PORT                 ; all of them, at once
#
# HOW IT STOPS: each loop is over COUNT, or over the files in DIR.
set -u
bytes() { printf '%b' "$(printf '%s' "$1" | sed 's/../\\x&/g')"; }
case "$1" in
make)
	dir=$2 secret=$3 i=$4 end=$(($4 + $5))
	while [ "$i" -lt "$end" ]; do
		id=$(printf %02x $((i % 256)))
		name=$(printf %06d "$i" | od -An -tx1 | tr -d ' \n')
		station=$(printf '02-00-00-00-%02x-%02x' $((i / 256 % 256)) $((i % 256)) | od -An -tx1 | tr -d ' \n')
		# User-Name, NAS-IP-Address, Calling-Station-Id, EAP-Message (an
		# identity response), and Message-Authenticator's head.
		body="0108${name}04067f0000011f13${station}4f0d02${id}000b01${name}5012"
		head="01${id}$(printf %04x $((20 + ${#body} / 2 + 16)))$(printf %032x $((i + 4096)))"
		bytes "$head${body}00000000000000000000000000000000" > "$dir/$i.bare"
		sum=$(openssl dgst -md5 -hmac "$secret" < "$dir/$i.bare" | sed 's/.*= *//')
		bytes "$head$body$sum" > "$dir/$i.packet"
		rm -f "$dir/$i.bare"
		i=$((i + 1))
	done
	;;
send)
	for packet in "$2"/*.packet; do
		cat "$packet" > "/dev/udp/127.0.0.1/$3"
	done
	;;
esac
