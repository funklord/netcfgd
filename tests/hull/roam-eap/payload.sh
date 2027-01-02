#!/bin/sh
# Fast roaming where each station logs in (FT-EAP), between two access points netcfgd
# runs, each on its own "machine" (project.md 10.1211).
#
# The roam-eap rig's shape: access point A is wlan0 in the root namespace, in bridge brA;
# B is wlan1 in namespace `b`, in brB, run by a second netcfgd. A veth joins the bridges,
# and is the LAN the keys travel over. Both ask one RADIUS server, a hostapd with no radio
# at 10.9.9.1, which puts the one user in VLAN 10.
#
# What a fast roam is for is asserted as what it is: the server is asked once, for the
# first association, and not at all for the roam. And what a roam must not lose: the
# station is in its VLAN's bridge on B, as on A, and B has the user's name. The control:
# B is given another roaming key, and the same roam asks the server. Wherever the station
# ends up then -- B refuses its keys, and it may go back to A -- it logged in to get there.
#
# Always exits 0 and reports through /verdict/roam-eap.
#
# HOW IT STOPS: every wait is bounded (the radios at 5 s, the access points at
# 20 s, each association at 15 s, each roam at 10 s), the steps are a fixed
# list, and the vm takes hostapd and wpa_supplicant with it.
set -u
PATH=/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/bin
export PATH
out=/verdict/roam-eap
: > "$out"
say() { echo "$*" >> "$out"; echo "roam-eap: $*"; }
mount -t tmpfs -o size=64m tmpfs /tmp 2>/dev/null
work=/tmp/roam-eap
mkdir -p "$work/a/etc/secrets" "$work/a/run" "$work/b/etc/secrets" "$work/b/run" "$work/sta" "$work/as"
# The setup's complaints, for the failure report rather than the console.
exec 2>> "$work/setup.log"

build=/repo/c
for program in netcfgd ncfg; do
	if [ ! -x "$build/$program" ]; then
		say "VERDICT bad: $build/$program is not built on the host"
		exit 0
	fi
done

modprobe mac80211_hwsim radios=3
n=0
while [ ! -e /sys/class/net/wlan2 ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -e /sys/class/net/wlan2 ] || { say "VERDICT bad: hwsim gave no third radio"; exit 0; }
b0=$(cat /sys/class/net/wlan0/address)
b1=$(cat /sys/class/net/wlan1/address)
ip netns add b
iw phy "$(cat /sys/class/net/wlan1/phy80211/name)" set netns name b
# The LAN between the two machines. Not `h` for a veth end: `ip link set h`
# reads it as `help` (the wds rig's lesson).
ip link add va type veth peer name vb netns b

# One configuration per machine, alike but for the radio and the bridge.
for side in a b; do
	if [ "$side" = a ]; then radio=wlan0 lan=va bridge=brA channel=1 address=10.9.9.1/24
	else radio=wlan1 lan=vb bridge=brB channel=6 address=10.9.9.2/24
	fi
	printf 's3cret-shared' > "$work/$side/etc/secrets/ap"
	printf 'a roaming key both machines hold' > "$work/$side/etc/secrets/roam"
	chmod 600 "$work/$side/etc/secrets/ap" "$work/$side/etc/secrets/roam"
	cat > "$work/$side/etc/netcfgd.conf" <<CONF
device $bridge {
	bridge { members = ["$radio", "$lan"] }
}
interface $bridge { config = "$address" }
device br-staff { bridge { } }
interface br-staff { }
interface $radio { }
interface $lan { }
access_point "roam-$side" {
	device       = "$radio"
	ssid         = "726f616d"
	channel      = $channel
	fast_roaming = true
	roaming_key  = "@secret:roam"
	wifi {
		radius {
			server = "10.9.9.1"
			port   = 18120
			secret = "@secret:ap"
			vlan "10" { bridge = "br-staff" }
		}
	}
}
CONF
done
ncfg_a() { NCFG_CONFIG_DIR="$work/a/etc" NCFG_RUN_DIR="$work/a/run" "$build/ncfg" "$@"; }
ncfg_b() {
	NCFG_CONFIG_DIR="$work/b/etc" NCFG_RUN_DIR="$work/b/run" ip netns exec b "$build/ncfg" "$@"
}
ncfg_a apply > "$work/a/apply.log" 2>&1
applied_a=$?
ncfg_b apply > "$work/b/apply.log" 2>&1
applied_b=$?
say "ncfg apply: a rc=$applied_a, b rc=$applied_b"

# What each rendered: the key management, and a name of its own.
for side in a b; do
	if [ "$side" = a ]; then radio=wlan0; else radio=wlan1; fi
	conf="$work/$side/run/hostapd/$radio.conf"
	say "  $side: $(grep -E '^(wpa_key_mgmt|mobility_domain|nas_identifier|bridge)=' "$conf" 2>/dev/null | tr '\n' ' ')"
done
names=$(cat "$work/a/run/hostapd/wlan0.conf" "$work/b/run/hostapd/wlan1.conf" 2>/dev/null |
	sed -n 's/^nas_identifier=//p' | sort -u | wc -l)

n=0
until [ -S "$work/a/run/hostapd/wlan0" ] && [ -S "$work/b/run/hostapd/wlan1" ] ||
    [ "$n" -gt 100 ]; do
	sleep 0.2
	n=$((n + 1))
done

# The server, now that its address is there: hostapd's own, one user, EAP-pwd.
echo '10.9.9.0/24 s3cret-shared' > "$work/as/clients"
cat > "$work/as/users" <<'CONF'
"alice@example.org" PWD "wonderland"
radius_accept_attr=64:d:13
radius_accept_attr=65:d:6
radius_accept_attr=81:s:10
CONF
cat > "$work/as/hostapd.conf" <<CONF
driver=none
interface=as0
ctrl_interface=$work/as/ctrl
radius_server_clients=$work/as/clients
radius_server_auth_port=18120
eap_server=1
eap_user_file=$work/as/users
CONF
hostapd -B -P "$work/as/pid" -f "$work/as/log" -d "$work/as/hostapd.conf" >/dev/null 2>&1
n=0
until [ -S "$work/as/ctrl/as0" ] || [ "$n" -gt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
accepted() { grep -c 'RADIUS SRV: Reply to' "$work/as/log"; }

cat > "$work/sta.conf" <<CONF
ctrl_interface=$work/sta
network={
	ssid="roam"
	key_mgmt=FT-EAP WPA-EAP WPA-EAP-SHA256
	ieee80211w=1
	eap=PWD
	identity="alice@example.org"
	password="wonderland"
	bssid=$b0
}
CONF
wpa_supplicant -B -i wlan2 -c "$work/sta.conf" -d -f "$work/sta.log" >/dev/null 2>&1
status() { wpa_cli -p "$work/sta" -i wlan2 status 2>/dev/null; }
n=0
until status | grep -q '^wpa_state=COMPLETED' || [ "$n" -gt 150 ]; do
	sleep 0.1
	n=$((n + 1))
done
first=$(status | grep -E '^(bssid|key_mgmt)=' | tr '\n' ' ')
say "joins: $first"

asked_first=$(accepted)

# roam TO WANT: the reading both roams take.
roam() {
	wpa_cli -p "$work/sta" -i wlan2 set_network 0 bssid any >/dev/null
	wpa_cli -p "$work/sta" -i wlan2 scan >/dev/null
	sleep 3
	wpa_cli -p "$work/sta" -i wlan2 roam "$1" >/dev/null 2>&1
	n=0
	until status | grep -q "^bssid=$1" && status | grep -q '^wpa_state=COMPLETED' ||
	    [ "$n" -gt 100 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	status | grep -E '^(bssid|key_mgmt|wpa_state)=' | tr '\n' ' '
}
# The station as an access point has it: its VLAN and its user.
seen_on() {
	hostapd_cli -p "$work/$1/run/hostapd" -i "$2" all_sta 2>/dev/null |
		grep -E '^(vlan_id|dot1xAuthSessionUserName)=' | tr '\n' ' '
}
on_a=$(seen_on a wlan0)
say "  on a: $on_a"
second=$(roam "$b1")
asked_roam=$(accepted)
on_b=$(seen_on b wlan1)
master=$(ip -n b -o link show wlan1.10 2>/dev/null | sed -n 's/.* master \([^ ]*\) .*/\1/p')
say "roams: $second"
say "  on b: $on_b, wlan1.10 in ${master:-no bridge}"
roamed_ft=$(grep -c "SME: Authentication response: peer=$b1 auth_type=2 " "$work/sta.log")
say "  the server answered $asked_first time(s) for the association, $((asked_roam - asked_first)) for the roam"

ncfg_a plan > "$work/a/plan.log" 2>&1
ncfg_b plan > "$work/b/plan.log" 2>&1
again=$(cat "$work/a/plan.log" "$work/b/plan.log" | grep -c '^nothing to do')
say "second plans: a $(head -1 "$work/a/plan.log"); b $(head -1 "$work/b/plan.log")"

# The control: b with another key. The keys do not arrive, and a station that has
# forgotten b has to ask the server.
wpa_cli -p "$work/sta" -i wlan2 terminate >/dev/null 2>&1
n=0
while [ -S "$work/sta/wlan2" ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
printf 'another key' > "$work/b/etc/secrets/roam"
ncfg_b apply > "$work/b/rekey.log" 2>&1
say "b is given another roaming key: rc=$?, $(grep -c 'roaming_key' "$work/b/rekey.log") line(s) naming it"
n=0
until [ "$(hostapd_cli -p "$work/b/run/hostapd" -i wlan1 status 2>/dev/null | sed -n 's/^state=//p')" = ENABLED ] ||
    [ "$n" -gt 100 ]; do
	sleep 0.1
	n=$((n + 1))
done
wpa_supplicant -B -i wlan2 -c "$work/sta.conf" -d -f "$work/sta2.log" >/dev/null 2>&1
n=0
until status | grep -q '^wpa_state=COMPLETED' || [ "$n" -gt 150 ]; do
	sleep 0.1
	n=$((n + 1))
done
asked_before=$(accepted)
third=$(roam "$b1")
asked_control=$(($(accepted) - asked_before))
say "roams again: $third"
say "  the server answered $asked_control time(s) for it"

failed=0
[ "$applied_a" -eq 0 ] && [ "$applied_b" -eq 0 ] || { say "  an apply failed"; failed=1; }
[ "$names" -eq 2 ] || { say "  the two access points were not given names of their own"; failed=1; }
case "$first" in *"bssid=$b0"*"key_mgmt=FT-EAP"*) ;; *) say "  the first association was not FT-EAP to $b0"; failed=1 ;; esac
case "$second" in *"bssid=$b1"*"key_mgmt=FT-EAP"*COMPLETED*) ;; *) say "  the station did not roam to $b1"; failed=1 ;; esac
[ "$asked_first" -ge 1 ] || { say "  the control failed: the server was not asked for the association"; failed=1; }
[ "$roamed_ft" -ge 1 ] || { say "  the roam to $b1 was not a fast transition"; failed=1; }
[ "$asked_roam" -eq "$asked_first" ] || { say "  the roam asked the server"; failed=1; }
case "$on_a" in *vlan_id=10*) ;; *) say "  the station was not in its VLAN on a"; failed=1 ;; esac
case "$on_b" in *vlan_id=10*) ;; *) say "  the roam lost the station its VLAN"; failed=1 ;; esac
[ "$master" = br-staff ] || { say "  its port on b is not in br-staff"; failed=1; }
case "$on_b" in *alice@example.org*) ;; *) say "  b does not know who it is"; failed=1 ;; esac
[ "$asked_control" -ge 1 ] || { say "  the control failed: a roam with another key asked nobody"; failed=1; }
[ "$again" -ge 2 ] || { say "  a second plan was not empty"; failed=1; }
if [ "$failed" -ne 0 ]; then
	for side in a b; do
		sed "s/^/  apply $side: /" "$work/$side/apply.log" | tail -10 >> "$out"
		sed "s/^/  plan $side: /" "$work/$side/plan.log" | head -6 >> "$out"
	done
	grep -E 'SME: Authentication response|FT: ' "$work/sta.log" | tail -8 | sed 's/^/  sta: /' >> "$out"
	tail -8 "$work/setup.log" | sed 's/^/  setup: /' >> "$out"
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
