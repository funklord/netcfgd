#!/bin/sh
# From the router: when each address stops and starts answering, for $1 s.
PATH=/usr/sbin:/sbin:/usr/bin:/bin
end=$(($(date +%s) + $1))
for a in 10.0.0.3 10.0.0.11 10.0.0.15; do
	(
		o=
		while [ "$(date +%s)" -lt "$end" ]; do
			if ping -c1 -W1 "$a" > /dev/null 2>&1; then r=up; else r=DOWN; fi
			[ "$r" = "$o" ] || echo "$(date +%T) $a $r" >> /verdict/watch
			o=$r
			sleep 0.3
		done
	) &
done
