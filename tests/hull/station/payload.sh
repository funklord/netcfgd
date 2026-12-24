#!/bin/sh
# netcfgd's own station against hostapd (0348, step 2; project.md
# #own-station-wpa2-hold). hostapd is wlan0 in namespace `ap`, the station wlan1.
# WPA3 (10.1099) and OWE (10.1102) after WPA2, and 802.1X (10.1105) last, in
# enterprise.sh.
#
# What only a real access point can say: that it agrees on the keys, that traffic
# crosses encrypted with them, that its changes of the group and the pairwise key are
# followed, and what a wrong passphrase, a refusal and its own end look like. The
# attacks are `c/tests/wpa_test.c`'s, which can send what hostapd never would.
#
# Always exits 0 and reports through /verdict/station.
#
# HOW IT STOPS: every wait is a count, every packet and every station has its own end
# in seconds, the steps are a fixed list, and the vm takes the rest with it.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
export PATH
out=/verdict/station
: > "$out"
failed=0
say() { echo "$*" >> "$out"; echo "station: $*"; }
ok() { # $1 what, $2 0 for yes
	if [ "$2" -eq 0 ]; then say "ok   $1"; else say "FAIL $1"; failed=1; fi
}
mount -t tmpfs -o size=64m tmpfs /tmp 2>/dev/null
work=/tmp/station
mkdir -p "$work"
try=/verdict/try_station
[ -x "$try" ] || { say "VERDICT bad: try_station was not built"; exit 0; }
"$try" 2>/dev/null
modprobe mac80211_hwsim radios=2
n=0
while [ ! -e /sys/class/net/wlan1 ] && [ "$n" -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
[ -e /sys/class/net/wlan1 ] || { say "VERDICT bad: hwsim gave fewer than two radios"; exit 0; }
ip netns add ap
iw phy "$(cat /sys/class/net/wlan0/phy80211/name)" set netns name ap
inap() { ip netns exec ap "$@"; }
inap ip link set lo up
ip link set wlan1 up
ip addr add 10.50.0.2/24 dev wlan1

# $1 a name, the rest further lines of hostapd.conf
serve() {
	{
		cat <<-CONF
		interface=wlan0
		driver=nl80211
		ctrl_interface=$work/ctrl
		hw_mode=g
		channel=1
		ssid=ours
		wpa=2
		wpa_key_mgmt=WPA-PSK
		rsn_pairwise=CCMP
		wpa_passphrase=correct horse
		CONF
		shift
		printf '%s\n' "$@"
	} > "$work/ap.conf"
	# Not by `inap`: in the background that is a shell, and killing it leaves hostapd.
	ip netns exec ap hostapd -t "$work/ap.conf" > "$work/hostapd.log" 2>&1 &
	served=$!
	n=0
	until grep -q AP-ENABLED "$work/hostapd.log" || [ "$n" -ge 100 ]; do sleep 0.1; n=$((n + 1)); done
	inap ip addr replace 10.50.0.1/24 dev wlan0
	ip netns exec ap python3 /payload/echo.py serve 10.50.0.1 2>> "$work/setup.log" &
	echoing=$!
}
silence() { kill "$served" "$echoing" 2>/dev/null; wait "$served" "$echoing" 2>/dev/null; }
# $1 a passphrase, $2 seconds: the station in the background, its words in $work/said
join() {
	NCFG_LOG=debug "$try" wlan1 ours "$1" "$2" > "$work/said" 2> "$work/station.log" &
	joined=$!
	n=0
	until grep -q . "$work/said" || [ "$n" -ge 200 ]; do sleep 0.1; n=$((n + 1)); done
}
join3() {
	NCFG_LOG=debug "$try" wlan1 ours "$1" "$2" "$3" > "$work/said" 2> "$work/station.log" &
	joined=$!
	n=0
	until grep -q . "$work/said" || [ "$n" -ge 200 ]; do sleep 0.1; n=$((n + 1)); done
}
crosses() { timeout 8 python3 /payload/echo.py ask 10.50.0.1 2>> "$work/setup.log"; }
# Each case's own words kept in the verdict, and the scan cache emptied between
# them: hwsim's access point keeps its address across configurations, so an
# entry heard under the last would be read as this one's.
# The flush is a scan, refused while another runs -- as one a station that ended by
# itself may have left -- so it is asked until it is done, ten seconds at most.
flush() {
	n=0
	until iw dev wlan1 scan flush > /dev/null 2>&1 || [ "$n" -ge 20 ]; do sleep 0.5; n=$((n + 1)); done
}
leave() {
	say "     $(head -c 300 "$work/said")"
	kill "$joined" 2>/dev/null; wait "$joined" 2>/dev/null; silence; flush
}
finish() {
	if [ "$failed" -eq 0 ]; then say "VERDICT ok"; else
		say "VERDICT bad"
		for log in said station.log hostapd.log sta heard setup.log wpas.log; do
			say "--- $log"; tail -n 25 "$work/$log" >> "$out" 2>/dev/null
		done
	fi
	exit 0
}
# OWE's transition mode (10.1107): the open "ours" names its hidden twin "ours-owe" on
# wlan0_1, which names it back; the station, told "ours" is OWE's, joins the twin encrypted.
owe_transition() {
	flush
	serve owe-transition wpa=0 owe_transition_ifname=wlan0_1 bss=wlan0_1 ctrl_interface="$work/ctrl" ssid=ours-owe \
		ignore_broadcast_ssid=1 wpa=2 wpa_key_mgmt=OWE rsn_pairwise=CCMP ieee80211w=2 owe_groups=19 \
		owe_transition_ifname=wlan0
	join3 "-" 30 owe
	grep -q '^up ' "$work/said"; ok "OWE transition: an open network's hidden twin is joined, encrypted" $?
	inap hostapd_cli -p "$work/ctrl" -i wlan0_1 all_sta > "$work/sta" 2>&1
	grep -q 'AKMSuiteSelector=00-0f-ac-18' "$work/sta"
	ok "  hostapd has it on the twin, by AKM 18" $?
	grep -q 'OWE twin' "$work/station.log"; ok "  and the station says it took the twin" $?
	if ! grep -q '^up ' "$work/said"; then
		say "--- hostapd on the twin"; grep -i 'wlan0_1\|bss\|owe' "$work/hostapd.log" | tail -n 15 >> "$out"
		say "--- heard"; iw dev wlan1 scan dump 2>&1 | grep -E '^BSS|SSID|Vendor|RSN|50:6f:9a' | head -n 20 >> "$out"
	fi
	leave
	if [ "$(cat /verdict/only 2>/dev/null)" = owe-transition ]; then
		# Run alone, a control: wpa_supplicant, which does transition mode itself, on the same.
		serve owe-transition wpa=0 owe_transition_ifname=wlan0_1 bss=wlan0_1 ctrl_interface="$work/ctrl" ssid=ours-owe \
			ignore_broadcast_ssid=1 wpa=2 wpa_key_mgmt=OWE rsn_pairwise=CCMP ieee80211w=2 owe_groups=19 \
			owe_transition_ifname=wlan0
		printf 'ctrl_interface=%s/wpas\nnetwork={\n\tssid="ours"\n\tkey_mgmt=OWE\n\tieee80211w=2\n}\n' \
			"$work" > "$work/wpas.conf"
		wpa_supplicant -i wlan1 -D nl80211 -c "$work/wpas.conf" > "$work/wpas.log" 2>&1 &
		wpas=$!
		n=0
		until grep -q CTRL-EVENT-CONNECTED "$work/wpas.log" || [ "$n" -ge 300 ]; do sleep 0.1; n=$((n + 1)); done
		grep -q CTRL-EVENT-CONNECTED "$work/wpas.log"; ok "  the control: wpa_supplicant joins it" $?
		grep -E 'CONNECTED|Trying to associate|OWE' "$work/wpas.log" | head -n 6 >> "$out"
		kill "$wpas" 2>/dev/null; wait "$wpas" 2>/dev/null
		silence; flush
	fi
}
# 802.11r (10.1112, 10.1113): a network of FT-PSK alone, which the station left out before, joined
# by a first association in its mobility domain, its keys changed under it -- the pairwise
# ones by FT's own 4-way again -- and one of WPA2's passphrase and FT-PSK, joined by FT.
# The transition itself needs two access points and a walk: `make hull-air-ft`.
ft_cases() {
	flush
	serve ft-only wpa_key_mgmt=FT-PSK mobility_domain=a1b2 nas_identifier=ap.netcfgd.test \
		ft_psk_generate_local=1 ft_over_ds=0 wpa_group_rekey=5 wpa_ptk_rekey=9
	join "correct horse" 40
	grep -q '^up ' "$work/said"; ok "802.11r: a network of FT-PSK alone is joined" $?
	grep -q 'associated by fast transition in mobility domain a1b2' "$work/station.log"
	ok "  by a first association in its mobility domain" $?
	crosses; ok "  and a packet crosses" $?
	inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
	grep -q 'AKMSuiteSelector=00-0f-ac-4' "$work/sta" && grep -q '\[AUTHORIZED\]' "$work/sta"
	ok "  hostapd has it by AKM 4, let in" $?
	sleep 14
	crosses; ok "  and a packet crosses after the keys were changed under it" $?
	n=$(grep -c 'changed the group key' "$work/station.log")
	[ "$n" -ge 1 ]; ok "  the group's $n time(s)" $?
	n=$(grep -c 'the keys are agreed' "$work/station.log")
	[ "$n" -ge 2 ]; ok "  and the pairwise one by FT's 4-way again ($((n - 1)))" $?
	kill -0 "$joined" 2>/dev/null; ok "  on one association all the while" $?
	leave
	serve ft-mixed "wpa_key_mgmt=WPA-PSK FT-PSK" mobility_domain=a1b2 nas_identifier=ap.netcfgd.test \
		ft_psk_generate_local=1 ft_over_ds=0
	join "correct horse" 30
	grep -q '^up ' "$work/said"; ok "a network of WPA2's passphrase and FT-PSK is joined" $?
	inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
	grep -q 'AKMSuiteSelector=00-0f-ac-4' "$work/sta"; ok "  by FT-PSK, AKM 4, and not the passphrase's AKM 2" $?
	crosses; ok "  and a packet crosses" $?
	leave
	# 10.1113: FT-PSK where the access point requires protected management frames, which
	# the station left out before; then FT-SAE, alone by hash to element, beside SAE by
	# hunting and pecking, and among all four as netcfgd's own access point offers them.
	serve ft-guarded wpa_key_mgmt=FT-PSK ieee80211w=2 mobility_domain=a1b2 nas_identifier=ap.netcfgd.test \
		ft_psk_generate_local=1 ft_over_ds=0 wpa_group_rekey=5
	join "correct horse" 30
	grep -q '^up ' "$work/said"; ok "FT-PSK requiring protected management frames is joined" $?
	inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
	grep -q 'AKMSuiteSelector=00-0f-ac-4' "$work/sta" && grep -q '\[MFP\]' "$work/sta"
	ok "  hostapd has it by AKM 4, its management frames protected" $?
	sleep 8
	crosses; ok "  and a packet crosses after the group key, and its management one, changed" $?
	leave
	serve ft-sae wpa_key_mgmt=FT-SAE ieee80211w=2 sae_pwe=1 mobility_domain=a1b2 nas_identifier=ap.netcfgd.test \
		ft_over_ds=0 wpa_group_rekey=5 wpa_ptk_rekey=9
	join3 "correct horse" 40 wpa3
	grep -q '^up ' "$work/said"; ok "802.11r: a network of FT-SAE alone is joined, by hash to element" $?
	grep -q 'associated by fast transition in mobility domain a1b2 (FT-SAE, AKM 9, management frames protected)' \
		"$work/station.log"
	ok "  by SAE and a first association in its mobility domain" $?
	crosses; ok "  and a packet crosses" $?
	inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
	grep -q 'AKMSuiteSelector=00-0f-ac-9' "$work/sta" && grep -q '\[MFP\]' "$work/sta" &&
		grep -q '\[AUTHORIZED\]' "$work/sta"
	ok "  hostapd has it by AKM 9, its management frames protected, let in" $?
	sleep 14
	crosses; ok "  and a packet crosses after the keys were changed under it" $?
	n=$(grep -c 'the keys are agreed' "$work/station.log")
	[ "$n" -ge 2 ]; ok "  the pairwise one by FT-SAE's 4-way again ($((n - 1)))" $?
	kill -0 "$joined" 2>/dev/null; ok "  on one association all the while" $?
	leave
	serve ft-sae-hunting "wpa_key_mgmt=SAE FT-SAE" ieee80211w=2 sae_pwe=0 mobility_domain=a1b2 \
		nas_identifier=ap.netcfgd.test ft_over_ds=0
	join3 "correct horse" 30 wpa3
	inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
	grep -q '^up ' "$work/said" && grep -q 'AKMSuiteSelector=00-0f-ac-9' "$work/sta"
	ok "SAE beside FT-SAE by hunting and pecking is joined by FT-SAE, AKM 9" $?
	crosses; ok "  and a packet crosses" $?
	leave
	serve ft-all "wpa_key_mgmt=WPA-PSK FT-PSK SAE FT-SAE" ieee80211w=1 sae_require_mfp=1 mobility_domain=a1b2 \
		nas_identifier=ap.netcfgd.test ft_psk_generate_local=1 ft_over_ds=0
	join3 "correct horse" 30 both
	inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
	grep -q '^up ' "$work/said" && grep -q 'AKMSuiteSelector=00-0f-ac-9' "$work/sta" && grep -q '\[MFP\]' "$work/sta"
	ok "netcfgd's own access point's four ways are joined by FT-SAE, protected" $?
	crosses; ok "  and a packet crosses" $?
	leave
}
# `make hull-station STATION_ONLY=eap` runs the 802.1X cases alone (10.1105).
if [ "$(cat /verdict/only 2>/dev/null)" = eap ]; then
	. /payload/enterprise.sh
	finish
fi
if [ "$(cat /verdict/only 2>/dev/null)" = owe-transition ]; then
	owe_transition
	finish
fi
if [ "$(cat /verdict/only 2>/dev/null)" = ft ]; then
	ft_cases
	finish
fi

# ---- the keys agreed, and changed by the access point every few seconds
serve rekey wpa_group_rekey=4 wpa_ptk_rekey=7
crosses; ok "nothing crosses before it is joined" "$((! $?))"
join "correct horse" 40
grep -q '^up ' "$work/said"; ok "hostapd and the station agree on keys" $?
crosses; ok "  and a packet crosses" $?
iw dev wlan1 link | grep -q 'SSID: ours'; ok "  the kernel says the radio is joined" $?
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q '\[AUTHORIZED\]' "$work/sta"; ok "  and hostapd that the station is let in" $?
sleep 18
crosses; ok "a packet crosses after the keys were changed under it" $?
n=$(grep -c 'changed the group key' "$work/station.log")
[ "$n" -ge 2 ]; ok "  the group's at least twice ($n)" $?
n=$(grep -c 'the keys are agreed' "$work/station.log")
[ "$n" -ge 2 ]; ok "  and the pairwise one at least once ($((n - 1)))" $?
kill -0 "$joined" 2>/dev/null; ok "  on one association all the while" $?
# From the access point to everybody, which the group key carries.
python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.bind(("10.50.0.255", 5555)); s.settimeout(6)
print(s.recvfrom(64)[0].decode())' > "$work/heard" 2>&1 &
listener=$!
sleep 1
inap python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
for n in range(4):
	s.sendto(b"everybody", ("10.50.0.255", 5555)); time.sleep(0.3)' 2>> "$work/setup.log"
wait "$listener"
grep -q everybody "$work/heard"; ok "what is sent to everybody is heard, by the group key in force" $?

# ---- told to leave
kill "$joined"; wait "$joined"; status=$?
grep -q '^end stopped' "$work/said" && [ "$status" -eq 0 ]; ok "told to leave, it leaves" $?
sleep 1
iw dev wlan1 link | grep -q 'Not connected'; ok "  and the kernel has the radio in no network" $?

# ---- the access point goes while it is joined
join "correct horse" 60
grep -q '^up ' "$work/said"; ok "joined again" $?
silence
n=0
while kill -0 "$joined" 2>/dev/null && [ "$n" -lt 400 ]; do sleep 0.1; n=$((n + 1)); done
grep -q '^end lost' "$work/said"; ok "the access point gone, the station says it lost it" $?
kill "$joined" 2>/dev/null
wait "$joined" 2>/dev/null
iw dev wlan1 scan flush > /dev/null 2>&1 # what was heard before is heard no more

# ---- what it must not join
join "correct horse" 30
wait "$joined"
grep -q '^end not-heard' "$work/said"; ok "with no access point there, it says nobody is heard" $?
serve plain
join "wrong horse" 40
wait "$joined"
grep -q '^end no-keys' "$work/said" && grep -q 'passphrase' "$work/said"
ok "another passphrase agrees on no keys, and is said to be the likely cause" $?
crosses; ok "  and nothing crosses" "$((! $?))"
silence
serve hidden ignore_broadcast_ssid=1
join "correct horse" 20
grep -q '^up ' "$work/said"; ok "a network that keeps its name to itself is found by asking" $?
kill "$joined" 2>/dev/null; wait "$joined" 2>/dev/null
silence
iw dev wlan1 scan flush > /dev/null 2>&1
serve guarded ieee80211w=2 wpa_key_mgmt=WPA-PSK-SHA256
join "correct horse" 20
wait "$joined"
grep -q '^end unfit' "$work/said"; ok "one that asks for more than this does is left alone, and said why" $?
say "     $(cat "$work/said")"
silence

ft_cases

# ---- WPA3-Personal (10.1099): SAE by hash to element, the station its own SME,
# protected management frames required. $1 a passphrase, $2 seconds, $3 wpa3 or both.
flush
serve sae wpa_key_mgmt=SAE ieee80211w=2 sae_pwe=1 wpa_group_rekey=5
join3 "correct horse" 40 wpa3
grep -q '^up ' "$work/said"; ok "WPA3: hostapd and the station agree by SAE, hash to element" $?
crosses; ok "  and a packet crosses" $?
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q 'AKMSuiteSelector=00-0f-ac-8' "$work/sta" && grep -q '\[MFP\]' "$work/sta" && grep -q '^sae_group=19' "$work/sta"
ok "  hostapd has it by AKM 8 in group 19, its management frames protected" $?
sleep 12
crosses; ok "  and a packet crosses after the group key, and its management one, changed" $?
n=$(grep -c 'changed the group key' "$work/station.log")
[ "$n" -ge 1 ]; ok "  changed $n time(s)" $?
leave
serve sae-both wpa_key_mgmt=SAE ieee80211w=2 sae_pwe=2
join3 "correct horse" 30 wpa3
grep -q '^up ' "$work/said"; ok "an access point offering both ways of the element is joined by hash to element" $?
leave
serve sae-hunting wpa_key_mgmt=SAE ieee80211w=2 sae_pwe=0
join3 "correct horse" 30 wpa3
grep -q '^up ' "$work/said" && grep -q 'SAE commit sent .*hunting and pecking' "$work/station.log"
ok "one offering hunting and pecking alone is joined by it (10.1099's 3b)" $?
crosses; ok "  and a packet crosses" $?
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q 'AKMSuiteSelector=00-0f-ac-8' "$work/sta" && grep -q '^sae_group=19' "$work/sta"
ok "  hostapd has it by AKM 8 in group 19" $?
leave
serve transition-hunting "wpa_key_mgmt=WPA-PSK SAE" ieee80211w=1 sae_pwe=0
join3 "correct horse" 30 both
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q '^up ' "$work/said" && grep -q 'AKMSuiteSelector=00-0f-ac-8' "$work/sta"
ok "a network of WPA2 and WPA3 by hunting and pecking is joined by SAE too" $?
leave
serve transition "wpa_key_mgmt=WPA-PSK SAE" ieee80211w=1 sae_pwe=2
join3 "correct horse" 30 both
grep -q '^up ' "$work/said"; ok "a network of WPA2 and WPA3 is joined" $?
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q 'AKMSuiteSelector=00-0f-ac-8' "$work/sta"; ok "  by SAE and not by the passphrase it also takes" $?
leave
serve sae wpa_key_mgmt=SAE ieee80211w=2 sae_pwe=1
join3 "wrong horse" 30 wpa3
wait "$joined"
grep -q '^end turned-away' "$work/said"; ok "another password does not finish SAE, and nothing crosses" $?
leave
serve plain
join3 "correct horse" 20 wpa3
wait "$joined"
grep -q '^end unfit' "$work/said" && grep -q 'no SAE' "$work/said"
ok "a station of WPA3 alone does not join a network of WPA2's (no downgrade)" $?
leave

# ---- OWE (10.1102): an open network encrypted by Diffie-Hellman in the association,
# AKM 18, protected management frames required. The passphrase argument is unused.
serve owe wpa_key_mgmt=OWE ieee80211w=2 owe_groups=19 wpa_group_rekey=5
join3 "-" 30 owe
grep -q '^up ' "$work/said"; ok "OWE: an open network encrypted is joined by it" $?
crosses; ok "  and a packet crosses" $?
inap hostapd_cli -p "$work/ctrl" all_sta > "$work/sta" 2>&1
grep -q 'AKMSuiteSelector=00-0f-ac-18' "$work/sta" && grep -q '\[MFP\]' "$work/sta"
ok "  hostapd has it by AKM 18, its management frames protected" $?
sleep 12
crosses; ok "  and a packet crosses after the group key changed" $?
leave
serve plain
join3 "-" 20 owe
wait "$joined"
grep -q '^end unfit' "$work/said" && grep -q 'no OWE' "$work/said"
ok "  a network of OWE's is not taken for a WPA2 one" $?
leave
owe_transition

# ---- 802.1X (10.1105): WPA2-Enterprise, against hostapd's own EAP server
. /payload/enterprise.sh
finish
