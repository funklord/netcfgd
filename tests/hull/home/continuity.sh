#!/bin/sh
# Whether ml350 kept what it was using while netcfgd took over: a TCP
# connection held to "the internet", the NAS's files, and name lookups. The
# holder's sessions run on that box over a long-lived connection, and its
# home is an NFS mount, so a switch that ends right but drops either on the
# way is a failure (project.md 10.993).
#
#     continuity.sh start      begin watching, in the background
#     continuity.sh check S    after S more seconds, say whether anything broke
#
# HOW IT STOPS: the watchers end at /verdict/stop, at /verdict/continuity-end,
# or after an hour; `check` waits S seconds and no more.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
v=/verdict
log=$v/continuity-ml350

watch_until() { [ ! -e $v/stop ] && [ ! -e $v/continuity-end ] && [ "$(date +%s)" -lt "$1" ]; }

case "$1" in
start)
	rm -f $v/continuity-end "$log"
	: > "$log"
	end=$(($(date +%s) + 3600))
	# One connection, a line a second; the router writes down when each
	# arrives. nc ends when the connection does, and that is written here.
	(
		n=0
		while watch_until "$end"; do n=$((n + 1)); echo "line $n"; sleep 1; done |
			nc -N 203.0.113.1 9 2> $v/held-nc.err
		rc=$?
		watch_until "$end" &&
			echo "$(date +%s) BROKEN the held connection ended, nc $rc: $(head -c 200 $v/held-nc.err)" >> "$log"
	) < /dev/null > /dev/null 2>&1 &
	# The NAS's file, every half second, each read bounded.
	(
		while watch_until "$end"; do
			timeout 3 cat /mnt/nas/file 2>/dev/null | grep -qx hello ||
				echo "$(date +%s) NFS a read failed or took over 3 s" >> "$log"
			sleep 0.5
		done
	) < /dev/null > /dev/null 2>&1 &
	# A name, every second.
	(
		while watch_until "$end"; do
			[ "$(timeout 3 getent hosts example.net | awk '{ print $1 }')" = 203.0.113.1 ] ||
				echo "$(date +%s) DNS example.net did not resolve" >> "$log"
			sleep 1
		done
	) < /dev/null > /dev/null 2>&1 &
	;;
check)
	sleep "$2"
	touch $v/continuity-end
	sleep 2
	# The longest wait between two lines the router received.
	gap=$(awk 'NR > 1 && $1 - p > m { m = $1 - p } { p = $1 } END { print m + 0 }' $v/held 2>/dev/null)
	lines=$(wc -l < $v/held 2>/dev/null || echo 0)
	echo "held: $lines lines, longest gap ${gap:-?} s"
	cat "$log"
	if [ "$lines" -lt "$(($2 / 2))" ] || [ "${gap:-99}" -gt 3 ] || [ -s "$log" ]; then
		echo broken
	else
		echo kept
	fi
	;;
esac
