#!/bin/sh
# PMKSA caching by netcfgd's own station (project.md 10.1139), on an air of
# hull's: two access points of the network `house`, channels 1 and 6, and a
# third vm the station, netcfgd with `backend = "netcfgd"`. WAY `sae`: hostapd
# with SAE; WAY `eap`: netcfgd's own `radius` access points, each asking a
# RADIUS server on its own machine, the station by TTLS and PAP
# (tests/hull/air-pmksa/ap.sh). The signals are set by `hull air`, and each
# step waits for the radio to be where the last one put it (`iw`):
#
#   - the first heard at -40, the second at -80: the station joins the first,
#     SAE or EAP in full, and keeps the PMKSA;
#   - the first sends it away: it joins the first again, by the cached
#     PMKSA, SAE or EAP skipped -- a rejoin;
#   - swapped: it roams to the second, in full, as it holds no PMKSA of the
#     second's;
#   - swapped back: it roams to the first by the cached PMKSA, SAE or EAP
#     skipped -- a roam back that is not a fast transition;
#   - the first's hostapd is started again, which holds no PMKSA: the station
#     offers it all the same, is turned away -- status 53 under SAE, EAP begun
#     under 802.1X -- drops it and joins in full.
#
#     sh tests/hull/air-pmksa/run.sh HULL WAY [off]    from the repository's
#                                                      root, after `make -C c`
#
# `off` is the control: the station's cache switched off (NCFG_STATION_PMKSA),
# under which every check that something was skipped must fail, and the run
# with it. How long the keys took from the join's start, cached and in full,
# is the station's own line, said and not judged.
#
# WHAT IS ASSERTED, AND BY WHOM
#   That it was skipped: the station's word that the access point took the
#   PMKSA, and the access point's -- hostapd's "using PMKSA caching" in its
#   debug log under SAE; under 802.1X the RADIUS server, which heard no request
#   for the rejoin or the roam back. That the fallback happened: the station's
#   word that the access point did not take it and that it joined in full,
#   hostapd's "No PMKSA cache entry found" under SAE, the RADIUS server asked
#   again under 802.1X, and the radio on the first at the end (`iw`). That a
#   roam left as it should (10.1141): the kernel never put an association off
#   by an access point's comeback time, which is what one that still held the
#   station answers; under SAE hostapd on each heard the station's
#   deauthentication as it roamed away, and the first never asked it by SA
#   Query before its restart.
#
# HOW IT STOPS: every machine is under `timeout`, each script ends by its own
# clock, hostapd with its machine; the core is this run's own, under
# AIR_PMKSA_DIR, removed at the start of the next run.
set -u
HULL=$1
way=${2:-sae}
control=${3:-on}
case "$way" in
	sae) skipped=SAE ;;
	eap) skipped=802.1X ;;
	*) echo "air-pmksa: the way is sae or eap, not $way" >&2; exit 1 ;;
esac
case "$control" in on|off) ;; *) echo "air-pmksa: the third word is off or nothing" >&2; exit 1 ;; esac
here=tests/hull/air-pmksa
[ -d "$here" ] || { echo "air-pmksa: run this from the repository's root"; exit 1; }
[ -x c/netcfgd ] || { echo "air-pmksa: build the C first: make -C c"; exit 1; }
for tool in /usr/sbin/hostapd /usr/sbin/hostapd_cli /usr/sbin/iw; do
	[ -x "$tool" ] || { echo "air-pmksa: skipped: the host has no $tool, which the machines run"; exit 0; }
done
dir=${AIR_PMKSA_DIR:-build/air-pmksa}
case "$dir" in
	/*|*..*|'') echo "air-pmksa: AIR_PMKSA_DIR must be relative and inside the tree" >&2; exit 1 ;;
esac
rm -rf "${dir:?}"
mkdir -p "$dir/run" "$dir/payload" "$dir/out"
dir=$(cd "$dir" && pwd)
chmod 700 "$dir/run"
XDG_RUNTIME_DIR=$dir/run
export XDG_RUNTIME_DIR
cp c/netcfgd "$dir/payload/netcfgd"
ln -s netcfgd "$dir/payload/ncfg"
cp "$here/ap.sh" "$here/station.sh" "$dir/payload/"
if [ "$way" = eap ]; then
	sh tests/hull/station/certs.sh "$dir/payload/certs" > /dev/null || { echo "air-pmksa: no certificates"; exit 1; }
fi
air=pmksa-$$
seconds=360
say() { echo "air-pmksa: $*"; }

body() { # NAME COMMAND...
	name=$1
	shift
	printf '(source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "%s") (wifi (air "%s") (radios 1)) (volumes (volume (host "%s") (guest "/payload") (mode ro)) (volume (host "%s") (guest "/out") (mode rw))) (command "/bin/sh" %s)' \
		"$name" "$air" "$dir/payload" "$dir/out" "$*"
}
{
	printf '(machines\n  (ap1 %s)\n' "$(body ap1 "\"/payload/ap.sh\" \"1\" \"$((seconds + 10))\" \"$way\"")"
	printf '  (ap2 %s))\n' "$(body ap2 "\"/payload/ap.sh\" \"6\" \"$((seconds + 10))\" \"$way\"")"
} > "$dir/aps.conf"
printf '(machine %s)\n' "$(body sta "\"/payload/station.sh\" \"$seconds\" \"$way\" \"$control\"")" > "$dir/sta.conf"

# `hull air` until the machine is on the air, twenty seconds at most.
tell() { # RX SIGNALS...
	tries=0
	until "$HULL" air "$air" signal "$@" > "$dir/tell.out" 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 40 ] || { cat "$dir/tell.out"; return 1; }
		sleep 0.5
	done
}
# Each side hears the other as it is heard.
signals() { # FIRST SECOND
	tell sta ap1="$1" ap2="$2" && tell ap1 sta="$1" && tell ap2 sta="$2"
}

(cd / && timeout -k 2 $((seconds + 90)) "$HULL" run -f "$dir/aps.conf" > "$dir/aps.out" 2>&1) &
aps=$!
sleep 3
(cd / && timeout -k 2 $((seconds + 70)) "$HULL" run -f "$dir/sta.conf" > "$dir/sta.out" 2>&1) &
sta=$!
# **Each step waits for what the station did, not for a clock** (10.1139): on a
# loaded host a guest stood still for 23 s, and a step on a timer found the
# station not yet where the step assumed. The access points are told through
# files in the shared /out.
lines() { wc -l < "$dir/sta.out" 2> /dev/null || echo 0; }
held() { # BSSID FROM_LINE SECONDS: the radio on BSSID in a sample after FROM_LINE
	n=0
	until tail -n "+$(($2 + 1))" "$dir/sta.out" 2> /dev/null | grep -q "^t=[0-9]* bssid=$1" ||
		[ "$n" -ge $(($3 * 5)) ]; do
		sleep 0.2
		n=$((n + 1))
	done
	tail -n "+$(($2 + 1))" "$dir/sta.out" 2> /dev/null | grep -q "^t=[0-9]* bssid=$1"
}
told=""
bssid() { sed -n 's/^bssid=//p' "$dir/out/$1" 2> /dev/null | head -1; }
signals -40 -80 && told="near"
n=0
until [ -n "$(bssid ap1)" ] && [ -n "$(bssid ap2)" ] || [ "$n" -ge 100 ]; do sleep 0.2; n=$((n + 1)); done
first=$(bssid ap1)
second=$(bssid ap2)
if held "$first" 0 90; then
	told="$told joined"
	sleep 5
	: > "$dir/out/deauth.ap1"
	sleep 3
	from=$(lines)
	held "$first" "$from" 40 && told="$told rejoined" && sleep 5
	from=$(lines)
	signals -80 -40 && held "$second" "$from" 60 && told="$told roamed" && sleep 5
	from=$(lines)
	signals -40 -80 && held "$first" "$from" 60 && told="$told back" && sleep 5
	: > "$dir/out/restart.ap1"
	sleep 5
	from=$(lines)
	held "$first" "$from" 60 && told="$told restarted" && sleep 5
fi
: > "$dir/out/end"
wait $sta
wait $aps
for name in ap1 ap2; do
	cp "$dir/out/$name" "$dir/$name.out" 2> /dev/null || : > "$dir/$name.out"
done
cp "$dir/out/sta.iwevent" "$dir/sta.iwevent" 2> /dev/null || : > "$dir/sta.iwevent"
cp "$dir/out/sta.stamped" "$dir/sta.stamped" 2> /dev/null || : > "$dir/sta.stamped"
cp "$dir/out/sta.modprobe" "$dir/sta.modprobe" 2> /dev/null || : > "$dir/sta.modprobe"

out=$(cat "$dir/sta.out")
bssid1=$(sed -n 's/^bssid=//p' "$dir/ap1.out" | head -1)
bssid2=$(sed -n 's/^bssid=//p' "$dir/ap2.out" | head -1)
station=$(sed -n 's/^address: //p' "$dir/sta.out" | head -1)
failed=0
ok() { # $1 what, $2 0 for yes
	if [ "$2" -eq 0 ]; then say "ok   $1"; else say "FAIL $1"; failed=$((failed + 1)); fi
}
if [ "$told" != "near joined rejoined roamed back restarted" ] || [ -z "$bssid1" ] || [ -z "$bssid2" ] || [ -z "$station" ]; then
	say "FAIL the machines were not all on the air: $told (${bssid1:-?}, ${bssid2:-?}, station ${station:-?})"
	sed 's/^/    /' "$dir/tell.out" | head -5
	tail -n 30 "$dir/sta.out" | sed 's/^/    sta: /'
	tail -n 10 "$dir/ap1.out" "$dir/aps.out" | sed 's/^/    ap: /'
	exit 1
fi
say "$way$([ "$control" = off ] && echo ', the control: no cache'): access points $bssid1 and $bssid2, station $station"
[ "$way" = eap ] && say "  rendered: $(sed -n 's/^rendered: //p' "$dir/ap1.out" | head -1)"

# The station's own lines, in order: which access point each join was to, how,
# and how long the keys took.
log=$(printf '%s\n' "$out" | grep '^station log: ')
joins=$(printf '%s\n' "$log" | sed -n 's/.*keys agreed with \([0-9a-f:]*\) \([0-9]*\) ms after the join began, \(.*\)$/\1 \2 \3/p')
say "the joins, the station's account (access point, ms to the keys, how):"
printf '%s\n' "$joins" | sed "s/$bssid1/first /; s/$bssid2/second/; s/^/air-pmksa:     /"
# Each join in turn: 1 the first, 2 the rejoin, 3 the roam, 4 the roam back, and
# from 5 those after the restart.
nth() { printf '%s\n' "$joins" | sed -n "${1}p"; }
printf '%s\n' "$(nth 1)" | grep -q "^$bssid1 [0-9]* by $skipped in full\$"
ok "joined the first, $skipped in full" $?
printf '%s\n' "$log" | grep -q "PMKSA cache: kept the PMK agreed with $bssid1"
ok "  and kept the PMKSA" $?
grep -q "deauthenticating $station" "$dir/ap1.out"
ok "the first sent it away (the rig)" $?
printf '%s\n' "$(nth 2)" | grep -q "^$bssid1 [0-9]* by the cached PMKSA, $skipped skipped\$"
ok "  it joined the first again by the cached PMKSA, $skipped skipped" $?
printf '%s\n' "$(nth 3)" | grep -q "^$bssid2 [0-9]* by $skipped in full\$"
ok "swapped, it roamed to the second, $skipped in full: it held none of its" $?
printf '%s\n' "$(nth 4)" | grep -q "^$bssid1 [0-9]* by the cached PMKSA, $skipped skipped\$"
ok "swapped back, it roamed to the first by the cached PMKSA, $skipped skipped" $?
# **A roam leaves on the channel held** (10.1141): its look given up first, or
# the deauthentication went out off the channel, the access point held the
# station, and the roam back waited a second on its comeback time.
comebacks=$(grep -c 'assoc comeback' "$dir/sta.iwevent")
[ -s "$dir/sta.iwevent" ] && [ "$comebacks" -eq 0 ]
ok "no association was put off by a comeback time, the kernel says ($comebacks)" $?
if [ "$way" = sae ]; then
	cat "$dir/out/ap1.hostapd.1" > "$dir/ap1.hostapd.1" 2> /dev/null
	cat "$dir/out/ap1.hostapd.2" > "$dir/ap1.hostapd.2" 2> /dev/null
	cat "$dir/out/ap2.hostapd.1" > "$dir/ap2.hostapd.1" 2> /dev/null
	used=$(grep -c "SAE: $station using PMKSA caching" "$dir/ap1.hostapd.1")
	[ "$used" -eq 2 ]
	ok "  hostapd on the first says it twice: \"SAE: $station using PMKSA caching\" ($used)" $?
	# hostapd says each frame twice, the second "(from queue)".
	commits=$(grep "authentication: STA=$station auth_alg=3 auth_transaction=1" "$dir/ap1.hostapd.1" |
		grep -vc 'from queue')
	[ "$commits" -eq 1 ]
	ok "  and heard one SAE commit from it before the restart, not three ($commits)" $?
	! grep -q "using PMKSA caching" "$dir/ap2.hostapd.1"
	ok "  hostapd on the second never did" $?
	grep -v 'from queue' "$dir/ap1.hostapd.1" | grep -q "deauthentication: STA=$station reason_code=3" &&
		grep -v 'from queue' "$dir/ap2.hostapd.1" | grep -q "deauthentication: STA=$station reason_code=3"
	ok "  each heard the station leave as it roamed away (reason 3)" $?
	queries=$(grep -c "STA $station IEEE 802.11: association SA Query attempt" "$dir/ap1.hostapd.1")
	[ "$queries" -eq 0 ]
	ok "  and the first never asked it by SA Query, holding it still ($queries)" $?
	grep -q "STA $station WPA: No PMKSA cache entry found for SAE" "$dir/ap1.hostapd.2"
	ok "restarted, hostapd on the first has no PMKSA for it, and says so" $?
	grep -q "authentication: STA=$station auth_alg=3 auth_transaction=1" "$dir/ap1.hostapd.2"
	ok "  and the station did SAE with it afresh" $?
	printf '%s\n' "$log" | grep -q "PMKSA cache: $bssid1 did not take the cached PMKSA (.*status 53: INVALID_PMKID)"
	ok "  the station says it was turned away with status 53, and dropped it" $?
else
	cp "$dir/out/ap1.radius" "$dir/ap1.radius" 2> /dev/null
	cp "$dir/out/ap2.radius" "$dir/ap2.radius" 2> /dev/null
	# One EAP exchange is one session of the server's, whatever its packets.
	sessions1=$(grep -c 'RADIUS SRV: New session 0x[0-9a-f]* initialized' "$dir/ap1.radius")
	sessions2=$(grep -c 'RADIUS SRV: New session 0x[0-9a-f]* initialized' "$dir/ap2.radius")
	[ "$sessions1" -eq 2 ] && [ "$sessions2" -eq 1 ]
	ok "  the RADIUS servers were asked for the joins in full alone: the first's twice, of four joins ($sessions1), the second's once ($sessions2)" $?
	printf '%s\n' "$log" | grep -q "PMKSA cache: $bssid1 did not take the cached PMKSA (it began EAP"
	ok "restarted, the first began EAP; the station dropped the PMKSA" $?
	grep -q "pmksa before the restart: .*$station" "$dir/ap1.out"
	ok "  the first held the station's PMKSA before the restart (hostapd_cli pmksa)" $?
fi
after=$(nth 5)
printf '%s\n' "$after" | grep -q "^$bssid1 [0-9]* by $skipped in full, the cached PMKSA \(refused\|not taken\)\$" ||
	printf '%s\n' "$joins" | sed -n '5,$p' | grep -q "^$bssid1 [0-9]* by $skipped in full, the cached PMKSA"
ok "  and joined the first in full after it" $?
last=$(printf '%s\n' "$out" | grep -E '^t=' | tail -n 1)
printf '%s\n' "$last" | grep -q "bssid=$bssid1"
ok "the radio is on the first at the end ($last)" $?
cached=$(printf '%s\n' "$joins" | awk '/by the cached PMKSA/ { print $2 }' | tr '\n' ' ')
full=$(printf '%s\n' "$joins" | awk '/in full/ { print $2 }' | tr '\n' ' ')
say "keys in ms: cached ${cached:-none}; in full ${full:-none}; the roam back $(nth 4 | awk '{ print $2 }')"
# **The first join's keys wait on the kernel** (10.1141): its crypto API asks
# modprobe for each cipher name it has not yet built, once a boot. Said, not
# judged: how many it asked, how many no module answers to, and from the first
# asking to the last one's start.
say "the kernel's cipher lookups by modprobe: $(awk '$NF ~ /^crypto-/ { n++; if (!first) first = $1; last = $1; if ($NF ~ /-all$|\(/) none++ }
	END { if (n) printf "%d, %d of them for names no module has, %.2f s from the first to the last asked", n, none, last - first; else printf "none" }' "$dir/sta.modprobe"); the first join's keys $(nth 1 | awk '{ print $2 }') ms"
if [ "$failed" -ne 0 ]; then
	printf '%s\n' "$log" | grep -iE 'pmksa|keys agreed|joins |SAE|802.1X|ended|refused' | tail -n 60 | sed 's/^/    /'
	tail -n 20 "$dir/ap1.out" | sed 's/^/    ap1: /'
fi
say "$failed failed"
[ "$failed" -eq 0 ]
