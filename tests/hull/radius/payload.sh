#!/bin/sh
# An access point netcfgd runs, asking a RADIUS server (project.md 10.947), and
# the name each station logged in as (10.948).
#
# The RADIUS server is a second hostapd with no radio (`driver=none`) running
# its own built-in server, with one user and EAP-pwd, which needs no
# certificate -- so the image needs nothing beyond hostapd. netcfgd renders the
# access point from
#
#     wifi { radius { server = "127.0.0.1"; port = 18120; secret = "@secret:..." } }
#
# and hostapd has to accept that file and relay the station's EAP to the
# server. What is asserted:
#
#   - the control: a station with the wrong password is refused, which shows
#     the server is checking rather than admitting everybody;
#   - the reading: a station with the right one completes 802.1X;
#   - `ncfg wifi clients`, through the daemon's socket, names the user -- and
#     names nobody for the refused station, whose identity was only a claim;
#   - the server puts the station in VLAN 10, and hostapd puts it in
#     `br-staff`, the bridge the document maps VLAN 10 to (10.949);
#   - a second plan has nothing to do -- not even with hostapd's port in a
#     bridge netcfgd manages -- and one after the server's port is edited
#     names the restart.
#
# Always exits 0 and reports through /verdict/radius, as the other rigs do.
#
# HOW IT STOPS: every wait is bounded (the radios at 5 s, the server at 5 s,
# the access point at 20 s, the daemon at 5 s, each station at 30 s, the
# client list at 10 s), the steps are a fixed list, and the vm takes the two
# hostapds, the supplicant and the daemon with it.
set -u
PATH=/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/bin
export PATH
out=/verdict/radius
: > "$out"
say() { echo "$*" >> "$out"; echo "radius: $*"; }
mount -t tmpfs -o size=64m tmpfs /tmp 2>/dev/null
work=/tmp/radius
mkdir -p "$work/etc/secrets" "$work/run" "$work/sta" "$work/as"
ip link set lo up

build=/repo/c
for program in netcfgd ncfg; do
	if [ ! -x "$build/$program" ]; then
		say "VERDICT bad: $build/$program is not built on the host"
		exit 0
	fi
done

modprobe mac80211_hwsim radios=2
# The VLAN's bridge (10.949): netcfgd makes it, and hostapd adds wlan0.10.
modprobe bridge 2>/dev/null
n=0
while [ ! -e /sys/class/net/wlan1 ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -e /sys/class/net/wlan1 ] || { say "VERDICT bad: hwsim gave no second radio"; exit 0; }

# The RADIUS server: hostapd's own, on 18120 so nothing else's default port is
# assumed, knowing this access point by its secret and one user.
secret=s3cret-shared
cat > "$work/as/clients" <<CONF
127.0.0.1/32 $secret
CONF
# alice is put in VLAN 10 (10.949): Tunnel-Type VLAN, Tunnel-Medium-Type
# 802, Tunnel-Private-Group-ID 10, as a site's server would.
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
logger_stdout=-1
logger_stdout_level=1
CONF
hostapd -B -P "$work/as/pid" -f "$work/as/log" -d "$work/as/hostapd.conf" >/dev/null 2>&1
n=0
until [ -S "$work/as/ctrl/as0" ] || [ "$n" -gt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -S "$work/as/ctrl/as0" ] || say "  the RADIUS server never came up: $(tail -3 "$work/as/log" | tr '\n' ' ')"

# netcfgd's access point, `office` (6f6666696365), asking that server.
printf '%s' "$secret" > "$work/etc/secrets/office-radius"
chmod 600 "$work/etc/secrets/office-radius"
cat > "$work/etc/netcfgd.conf" <<'CONF'
interface wlan0 {
	config = "192.168.4.1/24"
}

device br-staff {
	bridge { }
}

interface br-staff {
	config = "192.168.10.1/24"
}

access_point "office" {
	device = "wlan0"
	channel = 1
	wifi {
		radius {
			server = "127.0.0.1"
			port = 18120
			secret = "@secret:office-radius"
			vlan "10" { bridge = "br-staff" }
		}
	}
}
CONF
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
"$build/ncfg" apply > "$work/apply.log" 2>&1
say "ncfg apply rc=$?"
conf="$work/run/hostapd/wlan0.conf"
say "  rendered: $(grep -E '^(ieee8021x|wpa|wpa_key_mgmt|ieee80211w|auth_server_addr|auth_server_port|dynamic_vlan)=' "$conf" 2>/dev/null | tr '\n' ' ')"
say "  vlan_file: $(cat "$work/run/hostapd/wlan0.vlan" 2>/dev/null | tr '\n' ' ')"
grep -q "^auth_server_shared_secret=$secret\$" "$conf" 2>/dev/null
rendered_secret=$?
n=0
until [ -S "$work/run/hostapd/wlan0" ] || [ "$n" -gt 100 ]; do
	sleep 0.2
	n=$((n + 1))
done
[ -S "$work/run/hostapd/wlan0" ] && ap_up=1 || ap_up=0
say "  the access point's control socket: $([ "$ap_up" -eq 1 ] && echo up || echo absent)"

# The daemon, for the socket `wifi clients` reads; the apply above did the
# work, so it is told not to repeat it.
"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
n=0
while [ ! -e "$work/run/fuzznet.sock" ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -e "$work/run/fuzznet.sock" ] || say "  the daemon's socket never appeared"

S() { wpa_cli -p "$work/sta" -i wlan1 "$@" 2>/dev/null; }
station() {
	cat > "$work/sta.conf" <<CONF
ctrl_interface=$work/sta
network={
	ssid="office"
	key_mgmt=WPA-EAP WPA-EAP-SHA256
	ieee80211w=1
	eap=PWD
	identity="alice@example.org"
	password="$1"
}
CONF
	wpa_supplicant -B -P "$work/sta.pid" -i wlan1 -c "$work/sta.conf" -d -f "$work/sta-$2.log" \
		>/dev/null 2>&1
	n=0
	until S status | grep -q '^wpa_state=COMPLETED' || [ "$n" -gt 300 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}

# The control: the wrong password, which must never complete.
station "rabbit-hole" wrong
wrong=$(S status | sed -n 's/^wpa_state=//p')
rejected=$(grep -c 'CTRL-EVENT-EAP-FAILURE' "$work/sta-wrong.log")
say "with the wrong password: ${wrong:-no state}, $rejected EAP failure(s)"
# And netcfgd names nobody for it: the identity it gave is a claim the server
# refused, and only an authorized station's name is reported.
"$build/ncfg" wifi clients wlan0 --json > "$work/clients-wrong.json" 2>&1
grep -q 'alice@example.org' "$work/clients-wrong.json" && claimed=1 || claimed=0
say "  its claimed name in the client list: $([ "$claimed" -eq 1 ] && echo shown || echo not shown)"
# Gone before the next one starts, or the next cannot bind the same control
# socket and every status read after is this one's -- the wrong password's.
# That is what failed two earlier runs. Bounded at 5 s.
old=$(cat "$work/sta.pid" 2>/dev/null)
[ -n "$old" ] && kill "$old" 2>/dev/null
n=0
while [ -n "$old" ] && [ -d "/proc/$old" ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
rm -f "$work/sta/wlan1" "$work/sta.pid"

# The reading: the right one.
station "wonderland" right
right=$(S status | sed -n 's/^wpa_state=//p')
key_mgmt=$(S status | sed -n 's/^key_mgmt=//p')
say "with the right password: ${right:-no state}, key_mgmt=${key_mgmt:-none}"

n=0
until "$build/ncfg" wifi clients wlan0 --json > "$work/clients.json" 2>&1 &&
    grep -q '"user":"alice@example.org"' "$work/clients.json" || [ "$n" -gt 100 ]; do
	sleep 0.1
	n=$((n + 1))
done
"$build/ncfg" wifi clients wlan0 > "$work/clients.txt" 2>&1
say "ncfg wifi clients wlan0:"
sed 's/^/  | /' "$work/clients.txt" >> "$out"
# 10.949: the station is on VLAN 10, so hostapd made wlan0.10 and put it in
# br-staff -- the bridge netcfgd made and addressed.
vlan_id=$(wpa_cli -p "$work/sta" -i wlan1 status >/dev/null 2>&1;
	hostapd_cli -p "$work/run/hostapd" -i wlan0 all_sta 2>/dev/null | sed -n 's/^vlan_id=//p')
master=$(ip -o link show wlan0.10 2>/dev/null | sed -n 's/.* master \([^ ]*\) .*/\1/p')
say "the station's VLAN: ${vlan_id:-none}; wlan0.10's bridge: ${master:-none}"
"$build/ncfg" plan > "$work/plan-again.log" 2>&1
again=$(grep -c '^nothing to do' "$work/plan-again.log")
say "a second plan: $(grep -v '^netcfgd: \[observe\]' "$work/plan-again.log" | head -1)"

# The server is read once, so pointing the document at another port is a
# restart the plan has to name (10.947) -- read out of the file hostapd was
# started from. Planned only: applying it would take the station off.
sed 's/port = 18120/port = 18121/' "$work/etc/netcfgd.conf" > "$work/etc/moved" &&
	mv "$work/etc/moved" "$work/etc/netcfgd.conf"
"$build/ncfg" plan > "$work/plan-moved.log" 2>&1
moved=$(grep -c 'access_point.wifi.radius' "$work/plan-moved.log")
say "after moving the server's port, the plan names it $moved time(s): $(grep -m1 'access_point.wifi.radius' "$work/plan-moved.log" | tr -s ' ')"

failed=0
[ "$vlan_id" = 10 ] || { say "  hostapd did not put the station in VLAN 10"; failed=1; }
[ "$master" = br-staff ] || { say "  wlan0.10 is not in br-staff"; failed=1; }
[ "$moved" -ge 1 ] || { say "  a moved RADIUS server planned no restart"; failed=1; }
[ "$rendered_secret" -eq 0 ] || { say "  the shared secret was not rendered from the store"; failed=1; }
[ "$ap_up" -eq 1 ] || { say "  hostapd did not take the RADIUS access point"; failed=1; }
[ "$wrong" != COMPLETED ] || { say "  the control failed: the wrong password was let in"; failed=1; }
[ "$rejected" -ge 1 ] || { say "  the control failed: no EAP failure for the wrong password"; failed=1; }
[ "$claimed" -eq 0 ] || { say "  a refused station's claimed name was reported as its user"; failed=1; }
[ "$right" = COMPLETED ] || { say "  the station did not complete 802.1X"; failed=1; }
# wpa_supplicant spells it WPA2-EAP, or WPA2-EAP-SHA256 where management frame
# protection let it take WPA3-Enterprise's key management, which it does here.
case "$key_mgmt" in *-EAP*) ;; *) say "  the station did not join by 802.1X"; failed=1 ;; esac
grep -q 'alice@example.org' "$work/clients.txt" ||
	{ say "  the text table does not name the user"; failed=1; }
grep -q '"user":"alice@example.org"' "$work/clients.json" ||
	{ say "  --json carries no user"; failed=1; }
[ "$again" -ge 1 ] || { say "  the second plan was not empty"; failed=1; }
if [ "$failed" -ne 0 ]; then
	sed 's/^/  apply: /' "$work/apply.log" | tail -10 >> "$out"
	sed 's/^/  plan: /' "$work/plan-again.log" | head -8 >> "$out"
	sed 's/^/  json: /' "$work/clients.json" | head -4 >> "$out"
	grep -E 'RADIUS|EAP' "$work/as/log" | tail -8 | sed 's/^/  server: /' >> "$out"
	grep -E 'EAP|CTRL-EVENT' "$work/sta-right.log" | tail -8 | sed 's/^/  sta: /' >> "$out"
	tail -5 "$work/daemon.log" | sed 's/^/  daemon: /' >> "$out"
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
