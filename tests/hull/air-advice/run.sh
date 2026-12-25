#!/bin/sh
# An access point asks netcfgd's own station to move, by 802.11v's BSS
# transition management (project.md 10.1130), on an air of hull's: two of
# netcfgd's own access points of one network, channels 1 and 6, 60 m apart,
# and a third vm the station, standing 20 m from the first -- which it joins,
# the louder -- and 40 m from the second, heard at about -68 dBm. The first
# asks it to move twice (tests/hull/air-advice/ap.sh): to an access point
# nobody hears, which it must refuse; then to the second, disassociation
# imminent, which it must accept and follow.
#
#     sh tests/hull/air-advice/run.sh HULL [WAY]    from the repository's root,
#                                                   after `make -C c`
#
# WAY is `ft`, the default: netcfgd's defaults with a `roaming_key`, FT-SAE
# with management frames protected, so the move is a fast transition and
# every frame of 802.11v goes protected. Or `plain`: WPA2's passphrase and no
# fast roaming, so the move is a join afresh -- to the access point named,
# not the loudest.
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
#
# HOW IT STOPS: every machine is under `timeout`, each script ends by its own
# clock, hostapd with its machine; the core is this run's own, under
# AIR_ADVICE_DIR, removed at the start of the next run.
set -u
HULL=$1
way=${2:-ft}
case "$way" in
	ft|plain) ;;
	*) echo "air-advice: the way is ft or plain, not $way" >&2; exit 1 ;;
esac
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
seconds=150

body() { # NAME EXTRA COMMAND...
	name=$1
	extra=$2
	shift 2
	printf '(source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "%s") (wifi (air "%s") (radios 1))%s (volumes (volume (host "%s") (guest "/payload") (mode ro)) (volume (host "%s") (guest "/out") (mode rw))) (command "/bin/sh" %s)' \
		"$name" "$air" "$extra" "$dir/payload" "$dir/out" "$*"
}
{
	printf '(machines\n  (ap1 %s)\n' "$(body ap1 " (segments \"ds-$$\")" "\"/payload/ap.sh\" \"1\" \"$((seconds + 20))\" \"$way\" \"1\" \"1\" \"ap2\"")"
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

(cd / && timeout -k 2 260 "$HULL" run -f "$dir/aps.conf" > "$dir/aps.out" 2>&1) &
aps=$!
sleep 3
(cd / && timeout -k 2 240 "$HULL" run -f "$dir/sta.conf" > "$dir/sta.out" 2>&1) &
sta=$!
told=""
air place ap1 0 0 && air place ap2 60 0 && air place sta 20 0 && told=placed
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
if [ "$told" != placed ] || [ -z "$bssid1" ] || [ -z "$bssid2" ] || [ -z "$station" ]; then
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
after=$(awk -v a="$moving" '$1 == "s" && $2 > a + 15 && $2 < a + 30' "$dir/sta.out" | grep -o 'bssid=[0-9a-f:]*' | sort -u | tr '\n' ' ')
[ "$after" = "bssid=$bssid2 " ]
ok "    and from 15 s after on the second (${after:-nothing})" $?
moved=$(awk -v a="$moving" '$1 == "s" && $2 > a && index($0, "bssid='"$bssid2"'") { printf "%.1f", $2 - a; exit }' "$dir/sta.out")
say "     on the second ${moved:-never} s after it was asked"
if [ "$way" = ft ]; then
	grep -q "^kernel: .*RX ReassocResp from $bssid2" "$dir/sta.out"
	ok "    by a reassociation, as the kernel says it: a fast transition" $?
	grep -q "moved by fast transition to $bssid2" "$dir/sta.out"
	ok "    and the station that its keys held" $?
	grep "^sta " "$dir/ap1.out" | grep -i "$station" | grep -q 'MFP'
	ok "    with management frames protected, so its answers went protected" $?
else
	grep -q "^kernel: .*RX AssocResp from $bssid2" "$dir/sta.out"
	ok "    by an association afresh, as the kernel says it" $?
	grep -q "leaving to join $bssid2 afresh" "$dir/sta.out"
	ok "    to the access point named, as the station says it" $?
fi
grep "^sta " "$dir/ap2.out" | grep -i "$station" | grep -q AUTHORIZED
ok "  and hostapd on the second holds it, let in" $?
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
