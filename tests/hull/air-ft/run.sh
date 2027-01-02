#!/bin/sh
# A walk between two of netcfgd's own access points of one network, offering
# fast transition, by netcfgd's own station (project.md 10.1112, 10.1113), on
# an air of hull's: two vms each an access point, channels 1 and 6, 60 m
# apart, and a third the station, which joins the first from 5 m and walks to
# 5 m from the second in 20 s. The default model and no shadowing or fading,
# so each link is -41 dBm at 5 m and -72 at 55 m, and the walk is the same
# every run.
#
#     sh tests/hull/air-ft/run.sh HULL [WAY]    from the repository's root,
#                                               after `make -C c`
#
# WAY is `psk`, the default: access points of `proto = "wpa2"`, offering
# FT-PSK, AKM 4, each deriving its keys alone. Or `sae`: netcfgd's own
# defaults, `wpa2+wpa3` with a `roaming_key`, offering FT-SAE, AKM 9, beside
# SAE, WPA2 and FT-PSK -- whose keys travel between the access points, so the
# two share a wired segment, each its radio bridged to it. Or `eap` (10.1212): `radius`
# access points with a `roaming_key`, offering FT-EAP, AKM 3, both asking one RADIUS
# server, a hostapd with no radio on the first machine, over the same segment.
#
# WHAT IS ASSERTED, AND BY WHOM
#   That the station joined the first access point by a first association in
#   the mobility domain -- the kernel's AssocResp, the station's word of which
#   AKM, and no transition before the walk: the control -- and moved to the
#   second by a fast transition: the kernel's ReassocResp from the second,
#   which nothing but a transition asks for, the station's word that the
#   reassociation's MIC held, hostapd on the second holding it by the way's
#   AKM, 4 or 9, and let in, and no join afresh. The longest gap in the ping
#   across the move is said, not judged. Under `eap` the server's word besides: asked
#   for the join's login, for none as the station moved, and for one more when the
#   second access point asks it to log in again (10.1213), after which the station is
#   held there still.
#
# HOW IT STOPS: every machine is under `timeout`, each script ends by its own
# clock, hostapd with its machine; the core is this run's own, under
# AIR_FT_DIR, removed at the start of the next run.
set -u
HULL=$1
way=${2:-psk}
case "$way" in
	psk) akm=4 name=FT-PSK ;;
	sae) akm=9 name=FT-SAE ;;
	eap) akm=3 name=FT-EAP ;;
	*) echo "air-ft: the way is psk, sae or eap, not $way" >&2; exit 1 ;;
esac
here=tests/hull/air-ft
[ -d "$here" ] || { echo "air-ft: run this from the repository's root"; exit 1; }
[ -x c/netcfgd ] || { echo "air-ft: build the C first: make -C c"; exit 1; }
for tool in /usr/sbin/hostapd /usr/sbin/hostapd_cli /usr/sbin/iw; do
	[ -x "$tool" ] || { echo "air-ft: skipped: the host has no $tool, which the run needs"; exit 0; }
done
dir=${AIR_FT_DIR:-build/air-ft}
case "$dir" in
	/*|*..*) echo "air-ft: AIR_FT_DIR must be relative and inside the tree" >&2; exit 1 ;;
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
	sh tests/hull/station/certs.sh "$dir/payload/certs" > /dev/null || { echo "air-ft: no certificates"; exit 1; }
fi
air=ft-$$
seconds=170

# One machine's body: NAME, then what follows (segments) and its COMMAND.
body() { # NAME EXTRA COMMAND...
	name=$1
	extra=$2
	shift 2
	printf '(source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "%s") (wifi (air "%s") (radios 1))%s (volumes (volume (host "%s") (guest "/payload") (mode ro)) (volume (host "%s") (guest "/out") (mode rw))) (command "/bin/sh" %s)' \
		"$name" "$air" "$extra" "$dir/payload" "$dir/out" "$*"
}
# The access points in one file, the segment between them being one file's: the wire
# FT-SAE's keys travel on, which FT-PSK's do not need.
{
	printf '(machines\n  (ap1 %s)\n' "$(body ap1 " (segments \"ds-$$\")" "\"/payload/ap.sh\" \"1\" \"$((seconds + 20))\" \"$way\" \"1\"")"
	printf '  (ap2 %s))\n' "$(body ap2 " (segments \"ds-$$\")" "\"/payload/ap.sh\" \"6\" \"$((seconds + 20))\" \"$way\" \"3\"")"
} > "$dir/aps.conf"
printf '(machine %s)\n' "$(body sta "" "\"/payload/station.sh\" \"$seconds\" \"$way\"")" > "$dir/sta.conf"

# `hull air` until the machine is on the air, twenty seconds at most.
air() {
	tries=0
	until "$HULL" air "$air" "$@" > "$dir/air.out" 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 40 ] || { cat "$dir/air.out"; return 1; }
		sleep 0.5
	done
}

(cd / && timeout -k 2 280 "$HULL" run -f "$dir/aps.conf" > "$dir/aps.out" 2>&1) &
aps=$!
sleep 3
(cd / && timeout -k 2 260 "$HULL" run -f "$dir/sta.conf" > "$dir/sta.out" 2>&1) &
sta=$!
told=""
air place ap1 0 0 && air place ap2 60 0 && air place sta 5 0 && told=placed
tries=0
until grep -q '^s .* bssid=' "$dir/sta.out" 2> /dev/null || [ "$tries" -ge 450 ]; do
	sleep 0.2
	tries=$((tries + 1))
done
grep -q '^s .* bssid=' "$dir/sta.out" && told="$told joined"
sleep 10
grep -q '^s ' "$dir/sta.out" && tail -n 1 "$dir/sta.out" | grep -q 'bssid=' && told="$told held"
"$HULL" air "$air" move sta 55 0 20 55 0 60 > "$dir/move.out" 2>&1 && told="$told walked"
wait $sta
wait $aps
# Each access point's account, as it wrote it to the shared volume.
cp "$dir/out/ap1" "$dir/ap1.out" 2> /dev/null || : > "$dir/ap1.out"
cp "$dir/out/ap2" "$dir/ap2.out" 2> /dev/null || : > "$dir/ap2.out"

bssid1=$(sed -n 's/^bssid=//p' "$dir/ap1.out" | head -1)
bssid2=$(sed -n 's/^bssid=//p' "$dir/ap2.out" | head -1)
station=$(sed -n 's/^address: //p' "$dir/sta.out" | head -1)
failed=0
say() { echo "air-ft: $*"; }
ok() { # $1 what, $2 0 for yes
	if [ "$2" -eq 0 ]; then say "ok   $1"; else say "FAIL $1"; failed=1; fi
}
if [ "$told" != "placed joined held walked" ] || [ -z "$bssid1" ] || [ -z "$bssid2" ]; then
	say "FAIL the walk did not happen: $told (access points ${bssid1:-?} and ${bssid2:-?})"
	sed 's/^/    /' "$dir/air.out" "$dir/move.out" | head -20
	tail -n 30 "$dir/sta.out" | sed 's/^/    sta: /'
	tail -n 10 "$dir/ap1.out" | sed 's/^/    ap1: /'
	tail -n 10 "$dir/aps.out" | sed 's/^/    aps: /'
	exit 1
fi
say "$name: access points $bssid1 and $bssid2; $(sed -n 's/^rendered: //p' "$dir/ap1.out" | head -1)"
first=$(grep -m1 '^s .* bssid=' "$dir/sta.out" | sed 's/.*bssid=\([0-9a-f:]*\).*/\1/')
last=$(grep '^s .* bssid=' "$dir/sta.out" | tail -n 1 | sed 's/.*bssid=\([0-9a-f:]*\).*/\1/')
[ "$first" = "$bssid1" ]; ok "the station joined the first access point ($first)" $?
grep -q "^kernel: .*RX AssocResp from $bssid1" "$dir/sta.out"
ok "  by an association, as the kernel says it: the control" $?
grep -q "associated by fast transition in mobility domain [0-9a-f]* ($name, AKM $akm" "$dir/sta.out"
ok "  and the station says it was the first in a mobility domain, by $name" $?
[ "$last" = "$bssid2" ]; ok "it is on the second when the walk ends ($last)" $?
grep -q "^kernel: .*RX ReassocResp from $bssid2" "$dir/sta.out"
ok "  by a reassociation, as the kernel says it, which only a transition asks for" $?
grep -q "moved by fast transition to $bssid2" "$dir/sta.out"
ok "  and the station that the reassociation's keys held" $?
! grep -q -E 'joined afresh|leaving roam' "$dir/sta.out"
ok "  with no join afresh" $?
grep "^sta " "$dir/ap2.out" | grep -i "$station" | grep "AKMSuiteSelector=00-0f-ac-$akm" | grep -q AUTHORIZED
ok "  and hostapd on the second holds it by AKM $akm, let in" $?
if [ "$way" = eap ]; then
	sessions=$(grep -c 'RADIUS SRV: New session 0x[0-9a-f]* initialized' "$dir/out/radius" 2> /dev/null)
	joined=$(grep -c '^station log: .*associated; 802.1X by' "$dir/sta.out")
	again=$(grep -c '^station log: .*asked to log in again; 802.1X by' "$dir/sta.out")
	finished=$(grep -c '^station log: .*802.1X succeeded' "$dir/sta.out")
	[ "$joined" -eq 1 ]
	ok "  with one login for the two, the join's ($joined)" $?
	grep -q '^asked .*: OK' "$dir/ap2.out"
	ok "asked by the second to log in again (the rig)" $?
	[ "$again" -eq 1 ] && [ "$finished" -eq 2 ]
	ok "  it did ($again; $finished logins done)" $?
	[ "${sessions:-0}" -eq 2 ]
	ok "  as the RADIUS server says: asked for those two and no more (${sessions:-0})" $?
	grep '^sta ' "$dir/ap2.out" | tail -n 1 | grep -q AUTHORIZED
	ok "  and the second holds it still, let in" $?
fi
# The longest gap between two pings answered, from the first answered after the join.
gap=$(sed -n 's/^p \([0-9.]*\) .*/\1/p' "$dir/sta.out" |
	awk 'NR > 1 && $1 - prev > worst { worst = $1 - prev } { prev = $1 } END { printf "%.1f", worst }')
say "     the longest gap in the ping: ${gap} s"
if [ "$failed" -ne 0 ]; then
	grep -E '^(kernel|daemon|station log): ' "$dir/sta.out" | tail -n 60 | sed 's/^/    /'
	grep -E '^(sta|hostapd): ' "$dir/ap2.out" | tail -n 20 | sed 's/^/    ap2: /'
	say "VERDICT bad"
	exit 1
fi
say "VERDICT ok"
