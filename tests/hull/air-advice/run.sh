#!/bin/sh
# An access point asks netcfgd's own station to move, by 802.11v's BSS
# transition management (project.md 10.1130), on an air of hull's: two of
# netcfgd's own access points of one network, channels 11 and 6, 60 m apart,
# and a third vm the station, standing 20 m from the first -- which it joins,
# the louder -- and 40 m from the second, heard at about -68 dBm. The first
# asks it to move twice (tests/hull/air-advice/ap.sh): to an access point
# nobody hears, which it must refuse; then to the second, disassociation
# imminent, which it must accept and follow. Then (10.1131) it is walked to
# 5 m from the first, its link to the second falls below -70 dBm, and it looks
# for another access point of the network and roams back: where the access
# points offer 802.11k's neighbour report, on the report's channels alone.
# The first is on channel 11 so that a look on every channel, which goes up
# from channel 1, reaches it only after ten others.
#
#     sh tests/hull/air-advice/run.sh HULL [WAY]    from the repository's root,
#                                                   after `make -C c`
#
# WAY is `ft`, the default: netcfgd's defaults with a `roaming_key`, FT-SAE
# with management frames protected, so the move is a fast transition and
# every frame of 802.11v goes protected. Or `plain`: WPA2's passphrase and no
# fast roaming, so the move is a join afresh -- to the access point named,
# not the loudest. Or `full`: WPA2 with fast roaming and no neighbour report,
# 802.11k's control, whose roam looks on every channel.
#
# Or `5ghz`: as `plain`, the first access point on channel 36 of 5 GHz, in
# SE's domain, which the station's kernel does not know, so it looks there by
# listening for beacons; the second's report names it there. Or `5ghz-full`,
# its control: as `full`, with the first on channel 36 likewise. Both stand
# where they do from the start: the station's first join waits for its look's
# end and takes the louder (10.1134), so it joins the first on 5 GHz although
# a look hears the second on 2.4 GHz seconds before. In both the walk back first stands
# 30 s at (20, 40), where the link to the second is below -70 dBm and the
# first heard 3 dB above it, short of the roam's 8 dB margin: a look there
# hears it and does not leave, so the control's look on every channel runs to
# its end and is measured whole. Then on to 5 m from the first.
#
# WHAT IS ASSERTED, AND BY WHOM
#   The control: the station joined the first by an association, as the
#   kernel says it, and told it it can be asked to move -- hostapd's
#   `ext_capab`, bit 19. The refusal: hostapd's BSS-TM-RESP with status 7, the
#   station's word why, and the station still on the first. The move: hostapd's
#   BSS-TM-RESP with status 0 naming the second, the radio on the second
#   (`iw`), the kernel's reassociation (ft) or association (plain) from it,
#   and hostapd on the second holding it, let in. Under `ft` hostapd holds the
#   station by [MFP] and took its answers, which it drops unprotected from such
#   a station: they went protected.
#   The neighbour report: the station asked the second for it and says what it
#   named; the roam's look, as the kernel says it (`iw event`'s "scan
#   finished" lists the channels), was on the report's two channels alone and
#   ended within 2 s. Under `full`, the control, it was on every channel; both
#   say how long it took. And the station is back on the first.
#   On 5 GHz: the report named the first on channel 36, and the roam's look
#   was on 2437 and 5180 MHz alone, within 2 s, and heard it there; the
#   control's look on every channel ran to its end, 5180 among them. Every
#   roam look after the move is listed with its length and channels.
#
# HOW IT STOPS: every machine is under `timeout`, each script ends by its own
# clock, hostapd with its machine; the core is this run's own, under
# AIR_ADVICE_DIR, removed at the start of the next run.
set -u
HULL=$1
way=${2:-ft}
case "$way" in
	ft|plain|full|5ghz|5ghz-full) ;;
	*) echo "air-advice: the way is ft, plain, full, 5ghz or 5ghz-full, not $way" >&2; exit 1 ;;
esac
# By fast transition; with neighbour reports; the first on 5 GHz.
case "$way" in ft|full|5ghz-full) fast=yes ;; *) fast="" ;; esac
case "$way" in ft|plain|5ghz) reports=yes ;; *) reports="" ;; esac
case "$way" in 5ghz*) five=yes; channel1=36; reach=5180 ;; *) five=""; channel1=11; reach=2462 ;; esac
here=tests/hull/air-advice
[ -d "$here" ] || { echo "air-advice: run this from the repository's root"; exit 1; }
[ -x c/netcfgd ] || { echo "air-advice: build the C first: make -C c"; exit 1; }
for tool in /usr/sbin/hostapd /usr/sbin/hostapd_cli /usr/sbin/iw; do
	[ -x "$tool" ] || { echo "air-advice: skipped: the host has no $tool, which the run needs"; exit 0; }
done
dir=${AIR_ADVICE_DIR:-build/air-advice-$way}
case "$dir" in
	/*|*..*|'') echo "air-advice: AIR_ADVICE_DIR must be relative and inside the tree" >&2; exit 1 ;;
esac
rm -rf "${dir:?}"
mkdir -p "$dir/run" "$dir/payload" "$dir/out"
dir=$(cd "$dir" && pwd)
chmod 700 "$dir/run"
XDG_RUNTIME_DIR=$dir/run
export XDG_RUNTIME_DIR
cp c/netcfgd "$dir/payload/netcfgd"
ln -s netcfgd "$dir/payload/ncfg"
cp "$here/ap.sh" "$here/station.sh" "$here/event.sh" "$dir/payload/"
chmod 755 "$dir/payload/event.sh"
air=advice-$$
seconds=170
[ -z "$five" ] || seconds=200

body() { # NAME EXTRA COMMAND...
	name=$1
	extra=$2
	shift 2
	printf '(source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "%s") (wifi (air "%s") (radios 1))%s (volumes (volume (host "%s") (guest "/payload") (mode ro)) (volume (host "%s") (guest "/out") (mode rw))) (command "/bin/sh" %s)' \
		"$name" "$air" "$extra" "$dir/payload" "$dir/out" "$*"
}
{
	printf '(machines\n  (ap1 %s)\n' "$(body ap1 " (segments \"ds-$$\")" "\"/payload/ap.sh\" \"$channel1\" \"$((seconds + 20))\" \"$way\" \"1\" \"1\" \"ap2\"")"
	printf '  (ap2 %s))\n' "$(body ap2 " (segments \"ds-$$\")" "\"/payload/ap.sh\" \"6\" \"$((seconds + 20))\" \"$way\" \"3\" \"0\" \"ap1\"")"
} > "$dir/aps.conf"
printf '(machine %s)\n' "$(body sta "" "\"/payload/station.sh\" \"$seconds\"")" > "$dir/sta.conf"

air() {
	tries=0
	until "$HULL" air "$air" "$@" > "$dir/air.out" 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 40 ] || { cat "$dir/air.out"; return 1; }
		sleep 0.5
	done
}

(cd / && timeout -k 2 $((seconds + 90)) "$HULL" run -f "$dir/aps.conf" > "$dir/aps.out" 2>&1) &
aps=$!
sleep 3
(cd / && timeout -k 2 $((seconds + 70)) "$HULL" run -f "$dir/sta.conf" > "$dir/sta.out" 2>&1) &
sta=$!
told=""
air place ap1 0 0 && air place ap2 60 0 && air place sta 20 0 && told=placed
# Once it is on the second, ten seconds more, then a walk to 5 m from the first:
# its link to the second falls below -70 dBm on the way (10.1131).
tries=0
second=""
while [ "$tries" -lt 600 ]; do
	second=$(sed -n 's/^bssid=//p' "$dir/out/ap2" 2> /dev/null | head -1)
	[ -n "$second" ] && grep -q "^s .* bssid=$second" "$dir/sta.out" 2> /dev/null && break
	sleep 0.2
	tries=$((tries + 1))
done
if [ -n "$second" ] && grep -q "^s .* bssid=$second" "$dir/sta.out"; then
	sleep 10
	if [ -n "$five" ]; then
		air move sta 20 40 10 20 40 30 5 0 10 && told="$told walked"
	else
		air move sta 5 0 10 && told="$told walked"
	fi
fi
wait $sta
wait $aps
for one in ap1 ap2; do
	cp "$dir/out/$one" "$dir/$one.out" 2> /dev/null || : > "$dir/$one.out"
	cp "$dir/out/$one-events" "$dir/$one.events" 2> /dev/null || : > "$dir/$one.events"
done

bssid1=$(sed -n 's/^bssid=//p' "$dir/ap1.out" | head -1)
bssid2=$(sed -n 's/^bssid=//p' "$dir/ap2.out" | head -1)
station=$(sed -n 's/^address: //p' "$dir/sta.out" | head -1)
failed=0
say() { echo "air-advice: $*"; }
ok() { # $1 what, $2 0 for yes
	if [ "$2" -eq 0 ]; then say "ok   $1"; else say "FAIL $1"; failed=1; fi
}
if [ "$told" != "placed walked" ] || [ -z "$bssid1" ] || [ -z "$bssid2" ] || [ -z "$station" ]; then
	say "FAIL the machines did not come up: $told (access points ${bssid1:-?} and ${bssid2:-?}, station ${station:-?})"
	tail -n 30 "$dir/sta.out" | sed 's/^/    sta: /'
	tail -n 20 "$dir/ap1.out" | sed 's/^/    ap1: /'
	tail -n 10 "$dir/aps.out" | sed 's/^/    aps: /'
	exit 1
fi
say "$way: access points $bssid1 and $bssid2, station $station; $(sed -n 's/^rendered: //p' "$dir/ap1.out" | head -1)"
# The guest clock's seconds of each request, from ap1's account.
nowhere=$(sed -n 's/^ask \([0-9.]*\) nowhere: .*/\1/p' "$dir/ap1.out" | head -1)
moving=$(sed -n 's/^ask \([0-9.]*\) to .*/\1/p' "$dir/ap1.out" | head -1)
grep '^ask ' "$dir/ap1.out" | sed 's/^/     /'
first=$(grep -m1 '^s .* bssid=' "$dir/sta.out" | sed 's/.*bssid=\([0-9a-f:]*\).*/\1/')
[ "$first" = "$bssid1" ]; ok "the station joined the first access point ($first)" $?
# How long the first join took (10.1134): from the station machine's clock at
# its start to the first sample on an access point, and the station's own word
# of the look it chose by.
clock=$(sed -n 's/^clock=//p' "$dir/sta.out" | head -1)
joined=$(awk -v c="${clock:-0}" '$1 == "s" && index($0, "bssid=") { printf "%.1f", $2 - c; exit }' "$dir/sta.out")
say "     on it ${joined:-never} s after the station's machine began its clock"
grep -m1 'joins [0-9a-f:]* at ' "$dir/sta.out" | sed 's/^station log: /     /; s/^/air-advice: /'
grep -q "^kernel: .*RX AssocResp from $bssid1" "$dir/sta.out"
ok "  by an association, as the kernel says it: the control" $?
ext=$(grep "^sta " "$dir/ap1.out" | grep -i "$station" | grep -o 'ext_capab=[0-9a-f]*' | head -1 | cut -d= -f2)
[ -n "$ext" ] && [ $((0x$(printf '%s' "$ext" | cut -c5-6) & 8)) -eq 8 ]
ok "  and said it may be asked to move: hostapd's ext_capab=$ext, bit 19" $?
[ -n "$nowhere" ] && [ -n "$moving" ]
ok "the first access point asked it to move, twice" $?
grep -q "BSS-TM-RESP $station status_code=7" "$dir/ap1.events"
ok "  to one nobody hears: refused, status 7, as hostapd heard it" $?
grep -q "the request to move from $bssid1 is refused" "$dir/sta.out"
ok "    and the station says why" $?
# Where it was in the 10 s before the second request.
before=$(awk -v a="$moving" '$1 == "s" && $2 > a - 10 && $2 < a' "$dir/sta.out" | grep -o 'bssid=[0-9a-f:]*' | sort -u | tr '\n' ' ')
[ "$before" = "bssid=$bssid1 " ]
ok "    and it stayed on the first (${before:-nothing})" $?
grep -q "BSS-TM-RESP $station status_code=0 bss_termination_delay=0 target_bssid=$bssid2" "$dir/ap1.events"
ok "  to the second, leaving: accepted, naming the second, as hostapd heard it" $?
# From 3 s after to 10 s after, before the walk back begins.
after=$(awk -v a="$moving" '$1 == "s" && $2 > a + 3 && $2 < a + 10' "$dir/sta.out" | grep -o 'bssid=[0-9a-f:]*' | sort -u | tr '\n' ' ')
[ "$after" = "bssid=$bssid2 " ]
ok "    and from 3 s after on the second (${after:-nothing})" $?
moved=$(awk -v a="$moving" '$1 == "s" && $2 > a && index($0, "bssid='"$bssid2"'") { printf "%.1f", $2 - a; exit }' "$dir/sta.out")
say "     on the second ${moved:-never} s after it was asked"
if [ -n "$fast" ]; then
	grep -q "^kernel: .*RX ReassocResp from $bssid2" "$dir/sta.out"
	ok "    by a reassociation, as the kernel says it: a fast transition" $?
	grep -q "moved by fast transition to $bssid2" "$dir/sta.out"
	ok "    and the station that its keys held" $?
fi
if [ "$way" = ft ]; then
	grep "^sta " "$dir/ap1.out" | grep -i "$station" | grep -q 'MFP'
	ok "    with management frames protected, so its answers went protected" $?
elif [ -z "$fast" ]; then
	grep -q "^kernel: .*RX AssocResp from $bssid2" "$dir/sta.out"
	ok "    by an association afresh, as the kernel says it" $?
	grep -q "leaving to join $bssid2 afresh" "$dir/sta.out"
	ok "    to the access point named, as the station says it" $?
fi
grep "^sta " "$dir/ap2.out" | grep -i "$station" | grep -q AUTHORIZED
ok "  and hostapd on the second holds it, let in" $?
# 802.11k (10.1131): walked back, the roam's look and where it ended.
back=$(awk -v b2="bssid=$bssid2" -v b1="bssid=$bssid1" '$1 == "s" { if (index($0, b2)) on2 = 1; else if (on2 && index($0, b1)) { print $2; exit } }' "$dir/sta.out")
last=$(grep '^s .* bssid=' "$dir/sta.out" | tail -n 1 | sed 's/.*bssid=\([0-9a-f:]*\).*/\1/')
[ -n "$back" ] && [ "$last" = "$bssid1" ]
ok "walked to the first, it roamed back to it, and is on it at the end" $?
# The roam's look: the last the kernel began before the station was back, and
# its end -- finished or cut short, after the station left early (10.1127) --
# with the channels the kernel says it was on.
look=$(sed -n 's/^event: \([0-9.]*\): wlan0 (phy #[0-9]*): scan \(started\|finished\|aborted\)\(.*\)/\1 \2\3/p' "$dir/sta.out" |
	awk -v back="${back:-0}" '$2 == "started" && $1 < back { begun = $1; line = ""; next }
		begun && line == "" && $2 != "started" { took = $1 - begun; line = $0 }
		END { if (line != "") { sub(/^[0-9.]+ [a-z]+:? ?/, "", line); sub(/,.*/, "", line);
			printf "%.1f %.1f %s", took, back - begun, line } }')
took=$(printf '%s' "$look" | cut -d' ' -f1)
roamed=$(printf '%s' "$look" | cut -d' ' -f2)
heard=$(printf '%s' "$look" | cut -d' ' -f3-)
channels=$(printf '%s\n' "$heard" | tr ' ' '\n' | grep -c '^[0-9]')
say "     the roam's look took ${took:-?} s, on ${channels} channel(s): ${heard:-none}; back on the first ${roamed:-?} s after it began"
# Every roam look from 3 s after the move to the second until back on the
# first: when it began, after the move; how it ended and when; its channels.
looks=$(sed -n 's/^event: \([0-9.]*\): wlan0 (phy #[0-9]*): scan \(started\|finished\|aborted\)\(.*\)/\1 \2\3/p' "$dir/sta.out" |
	awk -v from="${moving:-0}" -v back="${back:-0}" '$2 == "started" && $1 > from + 3 && $1 < back { begun = $1; next }
		begun && $2 != "started" { line = $0; sub(/^[0-9.]+ [a-z]+:? ?/, "", line); sub(/,.*/, "", line);
			n = split(line, f, " "); printf "%.1f %s %.1f %d %s\n", begun - from, $2 == "aborted" ? "aborted" : "finished", $1 - begun, n, line; begun = 0 }')
printf '%s\n' "$looks" | awk 'NF >= 4 { printf "air-advice:      a look %s s after the move: %s after %s s, %d channel(s)%s\n", $1, $2, $3, $4, $4 <= 4 ? ": " $5 " " $6 " " $7 " " $8 : "" }'
if [ -z "$reports" ]; then
	! grep -q "neighbour report names" "$dir/sta.out"
	ok "  the control: no neighbour report offered, none had" $?
	[ "${channels:-0}" -gt 2 ]
	ok "  and the roam's look was on every channel, as the kernel says it" $?
	if [ -n "$five" ]; then
		whole=$(printf '%s\n' "$looks" | awk '$2 == "finished" && $4 > 2 && index(" " $0 " ", " 5180 ") { print $3; exit }')
		[ -n "$whole" ]
		ok "  and a look on every channel, 5180 MHz among them, ran to its end: ${whole:-none} s" $?
	fi
else
	grep -q "asked $bssid2 for its neighbour report" "$dir/sta.out"
	ok "  the station asked the second for its neighbour report" $?
	grep -q "$bssid2's neighbour report names 1 other access point(s): $bssid1 channel $channel1; a roam's look is on 2437 $reach MHz alone" "$dir/sta.out"
	ok "    which named the first, on channel $channel1, as the station says it" $?
	[ "$(printf '%s\n' "$heard" | tr ' ' '\n' | grep '^[0-9]' | sort | tr '\n' ' ')" = "2437 $reach " ]
	ok "  and the roam's look was on its two channels alone, as the kernel says it" $?
	awk -v t="${took:-99}" 'BEGIN { exit !(t < 2) }'
	ok "    and ended within 2 s" $?
fi
gap=$(sed -n 's/^p \([0-9.]*\) .*/\1/p' "$dir/sta.out" |
	awk 'NR > 1 && $1 - prev > worst { worst = $1 - prev } { prev = $1 } END { printf "%.1f", worst }')
say "     the longest gap in the ping: ${gap} s"
if [ "$failed" -ne 0 ]; then
	grep -E '^(kernel|station log): ' "$dir/sta.out" | grep -vE 'EAPOL|key frame' | tail -n 60 | sed 's/^/    /'
	sed 's/^/    ap1 events: /' "$dir/ap1.events" | tail -n 20
	grep -E '^(sta|ask|set|own) ' "$dir/ap1.out" | tail -n 20 | sed 's/^/    ap1: /'
	say "VERDICT bad"
	exit 1
fi
say "VERDICT ok"
