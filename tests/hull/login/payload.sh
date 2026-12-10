#!/bin/sh
# A station logging in to an access point netcfgd runs, admitted or refused
# by fuzznet (project.md 10.954).
#
#   station --EAP-TTLS/PAP--> hostapd (netcfgd's access point)
#           --RADIUS, loopback--> FreeRADIUS (ends the TLS, on this host)
#           --exec--> ncfg login radius --> the daemon's fuzznet node
#
# netcfgd ends no TLS and speaks no EAP (0016); fuzznet keeps the logins and
# decides (its sec 1737). netcfgd writes and starts that FreeRADIUS from the
# access point's `login` block, beside the hostapd it starts.
# What is asserted:
#
#   - `ncfg login add`, `password` and `list` keep a login in fuzznet, and
#     `check` says what a station would get, for the wrong password and the
#     right one -- the control and the reading without a radio;
#   - a station with the wrong password is refused: something checks;
#   - `ncfg apply` starts FreeRADIUS beside hostapd, which asks it on loopback;
#   - with the right one it completes 802.1X, `ncfg wifi clients` names it
#     `alice` -- the inner name, carried out of the tunnel -- and the login's
#     `vlan=10` puts it in VLAN 10, which hostapd bridges into br-staff;
#   - a device's own certificate logs its person in, with her name and VLAN,
#     and one that is nobody's, another CA's, or taken away does not;
#   - a second plan has nothing to do, and one after the certificate is
#     rotated in the store names the restart;
#   - a FreeRADIUS killed under a live hostapd is the access point down: the
#     plan starts it, the apply brings FreeRADIUS back, a station logs in;
#   - so is the service stopped and started, which leaves both running with
#     their records gone: one FreeRADIUS after, and a station logs in;
#   - once `ncfg login remove` has taken the login away, the same password is
#     refused: what the station is decided by is fuzznet's copy, live.
#
#   - a hundred logins begun and left there keep nobody out, and four hundred
#     do so for seconds and not for as long as somebody keeps beginning them.
#
# Always exits 0 and reports through /verdict/login, as the other rigs do.
#
#   - and refused to a station that was in before: one holding the key of its
#     last login, and one still connected, put off within seconds; so is a
#     phone whose certificate is taken away, and nobody else is.
#
# HOW IT STOPS: every wait is bounded (the radios at 5 s, the daemon at 5 s,
# the access point at 20 s, each station at 30 s, the
# client list at 10 s), the steps are a fixed list, and the vm takes the
# daemons with it.
set -u
PATH=/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/bin
export PATH
out=/verdict/login
: > "$out"
say() { echo "$*" >> "$out"; echo "login: $*"; }
mount -t tmpfs -o size=64m tmpfs /tmp 2>/dev/null
work=/tmp/login
mkdir -p "$work/etc/secrets" "$work/run" "$work/sta"
ip link set lo up

build=/repo/c
for program in netcfgd ncfg; do
	if [ ! -x "$build/$program" ]; then
		say "VERDICT bad: $build/$program is not built on the host"
		exit 0
	fi
done

modprobe mac80211_hwsim radios=2
modprobe bridge 2>/dev/null
n=0
while [ ! -e /sys/class/net/wlan1 ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -e /sys/class/net/wlan1 ] || { say "VERDICT bad: hwsim gave no second radio"; exit 0; }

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
		login {
			certificate = "@secret:office-cert"
			client_ca = "@secret:office-ca"
			vlan "10" { bridge = "br-staff" }
		}
	}
}
CONF
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"

# The daemon first: its fuzznet node is where the logins are kept.
# With the privileges packaging/systemd/netcfgd.service leaves it, which what
# it starts inherits: FreeRADIUS is told of no other user to become. Its store
# is outside the run directory, as root's is outside /run/netcfgd.
caps=-all,+net_admin,+net_raw,+chown,+sys_chroot,+setuid,+setgid,+net_bind_service,+kill
as_service() { setpriv --bounding-set "$caps" --inh-caps -all --no-new-privs "$@"; }
start_daemon() {
	# `exec`, or the pid is a shell's around it and a signal stops only that.
	(
		exec setpriv --bounding-set "$caps" --inh-caps -all --no-new-privs \
			"$build/netcfgd" --no-apply-on-start --fuzznet-dir "$work/store" \
			>> "$work/daemon.log" 2>&1
	) &
	daemon_pid=$!
}
mkdir -p "$work/store"
start_daemon
n=0
while [ ! -e "$work/run/fuzznet.sock" ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
[ -e "$work/run/fuzznet.sock" ] || say "  the daemon's fuzznet socket never appeared"

L() { "$build/ncfg" login "$@"; }
L add alice vlan=10 > "$work/add.log" 2>&1
add_rc=$?
printf 'wonderland\n' | L password alice > "$work/password.log" 2>&1
password_rc=$?
L list > "$work/list.log" 2>&1
say "ncfg login add rc=$add_rc, password rc=$password_rc; list:"
sed 's/^/  | /' "$work/list.log" >> "$out"
printf 'rabbit-hole\n' | L check alice > "$work/check-wrong.log" 2>&1
check_wrong=$?
printf 'wonderland\n' | L check alice > "$work/check-right.log" 2>&1
check_right=$?
say "ncfg login check, wrong password: rc=$check_wrong $(tr '\n' ' ' < "$work/check-wrong.log")"
say "ncfg login check, right password: rc=$check_right $(tr '\n' ' ' < "$work/check-right.log")"

# A throwaway CA and the server certificate FreeRADIUS proves this host with:
# its key and chain in one PEM, stored as a secret is.
cert() { # $1 the name the certificate carries, $2 the secret file
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" \
		-keyout "$work/server.key" -out "$work/server.csr" >/dev/null 2>&1
	openssl x509 -req -days 2 -in "$work/server.csr" -CA "$work/ca.pem" \
		-CAkey "$work/ca.key" -CAcreateserial -out "$work/server.pem" >/dev/null 2>&1
	cat "$work/server.key" "$work/server.pem" > "$2"
	chmod 600 "$2"
}
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=rig-ca \
	-keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
cert radius.rig "$work/etc/secrets/office-cert"
cp "$work/ca.pem" "$work/etc/secrets/office-ca"
chmod 600 "$work/etc/secrets/office-ca"
[ -s "$work/etc/secrets/office-cert" ] || say "  openssl made no server certificate"

as_service "$build/ncfg" apply > "$work/apply.log" 2>&1
say "ncfg apply rc=$?"
say "  rendered: $(grep -E '^(ieee8021x|wpa_key_mgmt|auth_server_addr|auth_server_port|dynamic_vlan)=' "$work/run/hostapd/wlan0.conf" 2>/dev/null | tr '\n' ' ')"
fr_pid=$(cat "$work/run/hostapd/wlan0.login.pid" 2>/dev/null)
[ -n "$fr_pid" ] && [ -d "/proc/$fr_pid" ] || fr_pid=
say "  FreeRADIUS: $([ -n "$fr_pid" ] && echo "running, pid $fr_pid" || echo 'not running')"
n=0
until [ -S "$work/run/hostapd/wlan0" ] || [ "$n" -gt 100 ]; do
	sleep 0.2
	n=$((n + 1))
done
[ -S "$work/run/hostapd/wlan0" ] && ap_up=1 || ap_up=0
say "  the access point's control socket: $([ "$ap_up" -eq 1 ] && echo up || echo absent)"

S() { wpa_cli -p "$work/sta" -i wlan1 "$@" 2>/dev/null; }
station() {
	cat > "$work/sta.conf" <<CONF
ctrl_interface=$work/sta
network={
	ssid="office"
	key_mgmt=WPA-EAP WPA-EAP-SHA256
	ieee80211w=1
	eap=${sta_eap:-TTLS}
	anonymous_identity="anonymous"
	identity="${sta_identity:-alice}"
	password="$1"
	phase2="${sta_inner:-auth=PAP}"
	ca_cert="$work/ca.pem"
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
# Gone before the next one starts, or the next cannot bind the same control
# socket and every status read after is this one's. Bounded at 5 s.
station_gone() {
	old=$(cat "$work/sta.pid" 2>/dev/null)
	[ -n "$old" ] && kill "$old" 2>/dev/null
	n=0
	while [ -n "$old" ] && [ -d "/proc/$old" ] && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	rm -f "$work/sta/wlan1" "$work/sta.pid"
}

station "rabbit-hole" wrong
wrong=$(S status | sed -n 's/^wpa_state=//p')
rejected=$(grep -c 'CTRL-EVENT-EAP-FAILURE' "$work/sta-wrong.log")
say "with the wrong password: ${wrong:-no state}, $rejected EAP failure(s)"
station_gone

station "wonderland" right
right=$(S status | sed -n 's/^wpa_state=//p')
key_mgmt=$(S status | sed -n 's/^key_mgmt=//p')
say "with the right password: ${right:-no state}, key_mgmt=${key_mgmt:-none}"
n=0
until "$build/ncfg" wifi clients wlan0 --json > "$work/clients.json" 2>&1 &&
    grep -q '"user":"alice"' "$work/clients.json" || [ "$n" -gt 100 ]; do
	sleep 0.1
	n=$((n + 1))
done
"$build/ncfg" wifi clients wlan0 > "$work/clients.txt" 2>&1
say "ncfg wifi clients wlan0:"
sed 's/^/  | /' "$work/clients.txt" >> "$out"
vlan_id=$(hostapd_cli -p "$work/run/hostapd" -i wlan0 all_sta 2>/dev/null | sed -n 's/^vlan_id=//p')
master=$(ip -o link show wlan0.10 2>/dev/null | sed -n 's/.* master \([^ ]*\) .*/\1/p')
say "the station's VLAN: ${vlan_id:-none}; wlan0.10's bridge: ${master:-none}"
station_gone
"$build/ncfg" plan > "$work/plan-again.log" 2>&1
again=$(grep -c '^nothing to do' "$work/plan-again.log")
say "a second plan: $(grep -v '^netcfgd: \[observe\]' "$work/plan-again.log" | head -1)"
# By a device's own certificate (10.956), FreeRADIUS checking who signed it and
# fuzznet saying whose it is: erin's phone; one the same CA signed that is
# nobody's; one of hers signed by a CA nobody named; and her phone once lost.
device() { # $1 its name, $2 the CA's files
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$work/$1.key" \
		-out "$work/$1.csr" >/dev/null 2>&1
	openssl x509 -req -days 2 -in "$work/$1.csr" -CA "$work/$2.pem" -CAkey "$work/$2.key" \
		-CAcreateserial -out "$work/$1.pem" >/dev/null 2>&1
}
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=stranger-ca \
	-keyout "$work/stranger.key" -out "$work/stranger.pem" >/dev/null 2>&1
device erins-phone ca
device found-phone ca
device forged-phone stranger
L add erin vlan=10 > /dev/null 2>&1
L certificate add erin "$work/erins-phone.pem" "erin's phone" > "$work/certificate.log" 2>&1
L certificate add erin "$work/forged-phone.pem" >> "$work/certificate.log" 2>&1
presented() { # $1 the device whose certificate, $2 the log's name
	cat > "$work/sta.conf" <<CONF
ctrl_interface=$work/sta
network={
	ssid="office"
	key_mgmt=WPA-EAP WPA-EAP-SHA256
	ieee80211w=1
	eap=TLS
	identity="anonymous"
	client_cert="$work/$1.pem"
	private_key="$work/$1.key"
	ca_cert="$work/ca.pem"
}
CONF
	wpa_supplicant -B -P "$work/sta.pid" -i wlan1 -c "$work/sta.conf" -d -f "$work/sta-$2.log" \
		>/dev/null 2>&1
	n=0
	until S status | grep -q '^wpa_state=COMPLETED' || [ "$n" -gt "$3" ]; do
		sleep 0.1
		n=$((n + 1))
	done
	S status | sed -n 's/^wpa_state=//p'
}
by_phone=$(presented erins-phone phone 300)
n=0
until "$build/ncfg" wifi clients wlan0 --json > "$work/clients-phone.json" 2>&1 &&
    grep -q '"user":"erin"' "$work/clients-phone.json" || [ "$n" -gt 100 ]; do
	sleep 0.1
	n=$((n + 1))
done
phone_user=$(sed -n 's/.*"user":"\([^"]*\)".*/\1/p' "$work/clients-phone.json")
phone_vlan=$(hostapd_cli -p "$work/run/hostapd" -i wlan0 all_sta 2>/dev/null | sed -n 's/^vlan_id=//p')
station_gone
say "by certificate, erin's phone: ${by_phone:-no state}, user ${phone_user:-none}, VLAN ${phone_vlan:-none}"
found=$(presented found-phone found 100)
found_failures=$(grep -c 'CTRL-EVENT-EAP-FAILURE' "$work/sta-found.log")
station_gone
say "  one the CA signed that is nobody's: ${found:-no state}, $found_failures EAP failure(s)"
forged=$(presented forged-phone forged 100)
forged_failures=$(grep -c 'CTRL-EVENT-EAP-FAILURE' "$work/sta-forged.log")
station_gone
say "  one kept as erin's that another CA signed: ${forged:-no state}, $forged_failures EAP failure(s)"
L certificate remove "$(L certificate list 2>/dev/null | sed -n "s/^\([0-9a-f]*\) .*erin's phone\$/\1/p")" >> "$work/certificate.log" 2>&1
lost=$(presented erins-phone lost 100)
station_gone
say "  erin's phone, taken from her: ${lost:-no state}"

# PEAP, which is what most devices try first (10.962): the password never sent,
# only an answer to a challenge, and fuzznet says whether it is right. Then the
# same inside TTLS, bare and in an EAP, which Windows offers too.
proved="" refused=""
for way in "PEAP auth=MSCHAPV2" "TTLS auth=MSCHAPV2" "TTLS autheap=MSCHAPV2"; do
	sta_eap=${way% *} sta_inner=${way#* }
	station "wonderland" proved
	got=$(S status | sed -n 's/^wpa_state=//p')
	who=$(hostapd_cli -p "$work/run/hostapd" -i wlan0 all_sta 2>/dev/null |
		sed -n 's/^dot1xAuthSessionUserName=//p; s/^vlan_id=//p' | tr '\n' ' ')
	station_gone
	proved="$proved${got:-none}/${who% } "
	say "proved by $way: ${got:-no state}, ${who:-nobody}"
done
sta_eap=PEAP sta_inner="auth=MSCHAPV2"
station "rabbit-hole" unproved
refused=$(S status | sed -n 's/^wpa_state=//p')
refusals=$(grep -c 'CTRL-EVENT-EAP-FAILURE' "$work/sta-unproved.log")
station_gone
say "  PEAP with the wrong password: ${refused:-no state}, $refusals EAP failure(s)"
sta_eap="" sta_inner=""

# A login with no VLAN, which nothing here had tried.
L add frank > /dev/null 2>&1
printf 'wonderland\n' | L password frank > /dev/null 2>&1
sta_identity=frank
station "wonderland" plain
plain=$(S status | sed -n 's/^wpa_state=//p')
plain_vlan=$(hostapd_cli -p "$work/run/hostapd" -i wlan0 all_sta 2>/dev/null | sed -n 's/^vlan_id=//p')
sta_identity=alice
station_gone
say "a login with no VLAN: ${plain:-no state}, VLAN ${plain_vlan:-none}"

# A certificate rotated in the store is a restart the plan names: FreeRADIUS
# read the old one at start. Planned only.
cp "$work/etc/secrets/office-cert" "$work/office-cert.old"
cert radius2.rig "$work/etc/secrets/office-cert"
"$build/ncfg" plan > "$work/plan-rotated.log" 2>&1
rotated=$(grep -c 'access_point.wifi.login.certificate' "$work/plan-rotated.log")
say "after rotating the certificate, the plan names it $rotated time(s)"
cp "$work/office-cert.old" "$work/etc/secrets/office-cert"

# FreeRADIUS gone from under a live hostapd: every station would be refused,
# so the access point is down, the plan says so, and an apply brings it back
# with the secret hostapd already has.
fr_pid=$(cat "$work/run/hostapd/wlan0.login.pid" 2>/dev/null)
[ -n "$fr_pid" ] && kill -KILL "$fr_pid" 2>/dev/null
n=0
while [ -n "$fr_pid" ] && [ -d "/proc/$fr_pid" ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
"$build/ncfg" plan > "$work/plan-died.log" 2>&1
died=$(grep -c 'backend.start wlan0' "$work/plan-died.log")
as_service "$build/ncfg" apply > "$work/apply-died.log" 2>&1
back_pid=$(cat "$work/run/hostapd/wlan0.login.pid" 2>/dev/null)
[ -n "$back_pid" ] && [ -d "/proc/$back_pid" ] || back_pid=
say "FreeRADIUS killed: the plan starts wlan0 $died time(s); after apply $([ -n "$back_pid" ] && echo "running, pid $back_pid" || echo 'not running')"
station "wonderland" revived
revived=$(S status | sed -n 's/^wpa_state=//p')
say "  and a station logs in again: ${revived:-no state}"
station_gone

# `systemctl stop` and `start`: systemd takes the run directory away and leaves
# what netcfgd started running (KillMode=process), so hostapd and FreeRADIUS
# are up with every record of them gone. The access point has to work after,
# with one FreeRADIUS and not a second that finds the port taken.
service_again() {
	kill -TERM "$daemon_pid"
	# Not /proc alone: until this shell waits for it, one that exited is there.
	n=0
	while [ -n "$(tr -d '\0' < "/proc/$daemon_pid/cmdline")" ] && [ "$n" -lt 100 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	rm -rf "$work/run"
	mkdir -p "$work/run"
	start_daemon
	n=0
	while [ ! -e "$work/run/fuzznet.sock" ] && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}
servers() { grep -lz '^freeradius$\|/freeradius$' /proc/[0-9]*/cmdline 2>/dev/null; }
after() { # $1 what happened, $2 the station's log, then an apply's options
	what=$1
	log=$2
	shift 2
	as_service timeout 60 "$build/ncfg" apply "$@" > "$work/apply-$log.log" 2>&1
	rc=$?
	count=$(servers | wc -l)
	station "wonderland" "$log"
	state=$(S status | sed -n 's/^wpa_state=//p')
	station_gone
	say "$what: apply rc=$rc, $count FreeRADIUS, a station: ${state:-no state}"
	[ "$rc" -eq 0 ] && [ "$count" -eq 1 ] && [ "$state" = COMPLETED ] && return
	outlived=0
	grep -v '^netcfgd: \[observe\]' "$work/apply-$log.log" | tail -4 | sed 's/^/  | /' >> "$out"
}
outlived=1
service_again
after "the service stopped and started" restarted
# The access point begun again: a second FreeRADIUS would find its port held by
# the one nobody has a record of.
sed -i 's/channel = 1$/channel = 6/' "$work/etc/netcfgd.conf"
before=$(servers)
after "  its access point begun again" replaced --restart-wedged wlan0
[ "$(servers)" != "$before" ] || { say "    which restarted nothing, so it showed nothing"; outlived=0; }
# And that one gone, with nothing left to say it should be there.
service_again
after "stopped and started again" again
for one in $(servers); do kill -KILL "$(echo "$one" | cut -d/ -f3)"; done
sleep 0.5
after "  its FreeRADIUS killed" bereft

# And taken off the air: the block gone from the document after such a restart.
on_air() { grep -lz '^hostapd$\|/hostapd$' /proc/[0-9]*/cmdline 2>/dev/null | wc -l; }
service_again
as_service timeout 60 "$build/ncfg" apply > /dev/null 2>&1
cp "$work/etc/netcfgd.conf" "$work/netcfgd.conf.whole"
sed -i '/^access_point/,$d' "$work/etc/netcfgd.conf"
as_service timeout 60 "$build/ncfg" apply > "$work/apply-removed.log" 2>&1
rc=$?
gone="$(on_air) hostapd, $(servers | wc -l) FreeRADIUS"
say "stopped and started, then the access point removed: apply rc=$rc, $gone left"
[ "$gone" = "0 hostapd, 0 FreeRADIUS" ] || { outlived=0
	grep -v '^netcfgd: \[observe\]' "$work/apply-removed.log" | tail -4 | sed 's/^/  | /' >> "$out"; }
cp "$work/netcfgd.conf.whole" "$work/etc/netcfgd.conf"
as_service timeout 60 "$build/ncfg" apply > /dev/null 2>&1

# Logins begun and left there (10.957). FreeRADIUS keeps a place for each, and
# with all of them taken it refuses everybody: 64 were enough once, for a
# minute. A hundred at once leaves room here, and after four hundred, which
# does not, there is room again once they have been idle 15 s.
radius_port=$(sed -n 's/^auth_server_port=//p' "$work/run/hostapd/wlan0.conf")
radius_secret=$(cat "$work/run/hostapd/wlan0.login-secret")
radius_log="$work/run/hostapd/wlan0.login/radius.log"
left_there() { # $1 the first one's number, $2 how many
	mkdir -p "$work/left-$1"
	half=$(($2 / 2))
	bash /payload/unfinished.sh make "$work/left-$1" "$radius_secret" "$1" "$half" &
	bash /payload/unfinished.sh make "$work/left-$1" "$radius_secret" $(($1 + half)) "$half"
	wait $!
	bash /payload/unfinished.sh send "$work/left-$1" "$radius_port"
}
began=$(cut -d. -f1 /proc/uptime)
left_there 1000 100
station "wonderland" beside
beside=$(S status | sed -n 's/^wpa_state=//p')
station_gone
full_before=$(grep -c 'Too many open sessions' "$radius_log")
say "beside 100 logins left unfinished: ${beside:-no state}, $full_before turned away for want of room"
left_there 2000 400
full=$(grep -c 'Too many open sessions' "$radius_log")
sleep 17
station "wonderland" after-full
after_full=$(S status | sed -n 's/^wpa_state=//p')
station_gone
say "  17 s after 400 more, $full turned away: ${after_full:-no state} ($(($(cut -d. -f1 /proc/uptime) - began)) s in all)"

# Revocation, for a station that has been in: hostapd can let one back by the
# key it kept from the last login (PMKSA caching), asking nobody. The same
# supplicant, so it still holds its side of that key, leaves, loses its login
# and comes back.
joined_in() { # $1 tenths of a second to wait for COMPLETED
	n=0
	until S status | grep -q '^wpa_state=COMPLETED' || [ "$n" -gt "$1" ]; do
		sleep 0.1
		n=$((n + 1))
	done
	S status | sed -n 's/^wpa_state=//p'
}
eaps() { grep -c 'CTRL-EVENT-EAP-SUCCESS' "$work/sta-held.log"; }
station "wonderland" held
S disconnect > /dev/null
S reconnect > /dev/null
back=$(joined_in 150)
say "a station that leaves and comes back: ${back:-no state}, after $(eaps) login(s)"
S disconnect > /dev/null
L remove alice > "$work/remove.log" 2>&1
S reconnect > /dev/null
kept_key=$(joined_in 150)
say "  and with its login removed meanwhile: ${kept_key:-no state}, after $(eaps) login(s)"
station_gone

# And one that is connected when its login goes (10.958): the daemon puts it
# off within seconds, with nobody asking the station again, and it does not get
# back. Somebody else's login going first leaves it on.
L add alice vlan=10 > /dev/null 2>&1
printf 'wonderland\n' | L password alice > /dev/null 2>&1
station "wonderland" connected
connected=$(S status | sed -n 's/^wpa_state=//p')
sleep 7
L remove frank > /dev/null 2>&1
sleep 12
undisturbed=$(S status | sed -n 's/^wpa_state=//p')
drops=$(grep -c 'CTRL-EVENT-DISCONNECTED' "$work/sta-connected.log")
off_within() { # $1 seconds to wait for the station to be off, which it says
	n=0
	while S status | grep -q '^wpa_state=COMPLETED' && [ "$n" -lt $(($1 * 10)) ]; do
		sleep 0.1
		n=$((n + 1))
	done
	echo $((n / 10))
}
L remove alice > "$work/remove.log" 2>&1
remove_rc=$?
took=$(off_within 30)
sleep 5
asked=$(S status | sed -n 's/^wpa_state=//p')
say "one connected (${connected:-no state}); another's login gone: ${undisturbed:-no state}, $drops drop(s)"
say "  its own gone: off in $took s, then ${asked:-no state}"
station_gone

# The same device in by its certificate and then by her password: what it came
# by last is what counts, so the certificate going does not put it off.
printf 'wonderland\n' | L password erin > /dev/null 2>&1
L certificate add erin "$work/erins-phone.pem" "erin's phone" >> "$work/certificate.log" 2>&1
presented erins-phone both 300 > /dev/null
station_gone
sta_identity=erin
station "wonderland" both-password
sta_identity=alice
sleep 7
L certificate remove "$(L certificate list 2>/dev/null | sed -n "s/^\([0-9a-f]*\) .*erin's phone\$/\1/p")" >> "$work/certificate.log" 2>&1
sleep 12
by_password=$(S status | sed -n 's/^wpa_state=//p')
password_drops=$(grep -c 'CTRL-EVENT-DISCONNECTED' "$work/sta-both-password.log")
station_gone
say "a device in by its certificate, then by password, the certificate taken away: ${by_password:-no state}, $password_drops drop(s)"

# A lost phone is put off alone: erin still has her login, and her password.
L certificate add erin "$work/erins-phone.pem" "erin's phone" >> "$work/certificate.log" 2>&1
phone_on=$(presented erins-phone phone-on 300)
sleep 7
L certificate remove "$(L certificate list 2>/dev/null | sed -n "s/^\([0-9a-f]*\) .*erin's phone\$/\1/p")" >> "$work/certificate.log" 2>&1
phone_took=$(off_within 30)
sleep 3
phone_off=$(S status | sed -n 's/^wpa_state=//p')
station_gone
say "erin's phone connected (${phone_on:-no state}), then taken from her: off in $phone_took s, then ${phone_off:-no state}"
grep 'put off' "$work/daemon.log" | sed 's/^/  | /' >> "$out"

# Revocation: the login gone, the same password refused.
say "ncfg login remove rc=$remove_rc: $(tr '\n' ' ' < "$work/remove.log")"
station "wonderland" removed
removed=$(S status | sed -n 's/^wpa_state=//p')
say "after the login was removed: ${removed:-no state}"
station_gone

failed=0
[ "$add_rc" -eq 0 ] && [ "$password_rc" -eq 0 ] || { say "  the login was not kept"; failed=1; }
grep -q 'login:alice .*vlan=10' "$work/list.log" || { say "  the list does not show alice with vlan=10"; failed=1; }
[ "$check_wrong" -ne 0 ] || { say "  ncfg login check admitted the wrong password"; failed=1; }
[ "$check_right" -eq 0 ] || { say "  ncfg login check refused the right password"; failed=1; }
[ -n "$fr_pid" ] || { say "  netcfgd did not start FreeRADIUS"; failed=1; }
[ "$again" -ge 1 ] || { say "  the second plan was not empty"; failed=1; }
[ "$rotated" -ge 1 ] || { say "  a rotated certificate planned no restart"; failed=1; }
[ "$died" -ge 1 ] || { say "  a dead FreeRADIUS planned nothing"; failed=1; }
[ -n "$back_pid" ] || { say "  the apply did not bring FreeRADIUS back"; failed=1; }
[ "$revived" = COMPLETED ] || { say "  no station could log in after it came back"; failed=1; }
[ "$ap_up" -eq 1 ] || { say "  hostapd did not take the access point"; failed=1; }
[ "$wrong" != COMPLETED ] || { say "  the control failed: the wrong password was let in"; failed=1; }
[ "$rejected" -ge 1 ] || { say "  the control failed: no EAP failure for the wrong password"; failed=1; }
[ "$right" = COMPLETED ] || { say "  the station did not complete 802.1X"; failed=1; }
case "$key_mgmt" in *-EAP*) ;; *) say "  the station did not join by 802.1X"; failed=1 ;; esac
grep -q '"user":"alice"' "$work/clients.json" || { say "  the client list does not name alice"; failed=1; }
[ "$vlan_id" = 10 ] || { say "  the login's vlan=10 did not reach hostapd"; failed=1; }
[ "$master" = br-staff ] || { say "  wlan0.10 is not in br-staff"; failed=1; }
[ "$remove_rc" -eq 0 ] || { say "  ncfg login remove failed"; failed=1; }
[ "$by_phone" = COMPLETED ] && [ "$phone_user" = erin ] && [ "$phone_vlan" = 10 ] ||
	{ say "  a device's certificate did not log erin in"; failed=1; }
[ "$found" != COMPLETED ] && [ "$found_failures" -ge 1 ] ||
	{ say "  a certificate that is nobody's was let in, or never asked about"; failed=1; }
[ "$forged" != COMPLETED ] && [ "$forged_failures" -ge 1 ] ||
	{ say "  a certificate from another CA was let in"; failed=1; }
[ "$lost" != COMPLETED ] || { say "  a certificate taken away was let in"; failed=1; }
[ "$plain" = COMPLETED ] && [ -z "$plain_vlan" ] ||
	{ say "  a login with no VLAN did not log in"; failed=1; }
[ "$outlived" -eq 1 ] ||
	{ say "  the access point did not survive the service being stopped and started"; failed=1; }
[ "$beside" = COMPLETED ] && [ "$full_before" -eq 0 ] ||
	{ say "  a hundred unfinished logins shut the access point"; failed=1; }
[ "$full" -ge 1 ] || { say "  four hundred filled nothing, so they showed nothing"; failed=1; }
[ "$after_full" = COMPLETED ] || { say "  a full table stayed full"; failed=1; }
[ "$(echo "$proved" | grep -o 'COMPLETED/alice 10\|COMPLETED/10 alice' | wc -l)" -eq 3 ] ||
	{ say "  a password proved by MSCHAPv2 did not log alice in, to her VLAN: $proved"; failed=1; }
[ "$refused" != COMPLETED ] && [ "$refusals" -ge 1 ] ||
	{ say "  a wrong password was let in by PEAP, or never asked about"; failed=1; }
[ "$back" = COMPLETED ] || { say "  a station that left could not come back"; failed=1; }
[ "$kept_key" != COMPLETED ] || { say "  a removed login came back by the key it had kept"; failed=1; }
[ "$undisturbed" = COMPLETED ] && [ "$drops" -eq 0 ] ||
	{ say "  somebody else's login going put this one off"; failed=1; }
[ "$connected" = COMPLETED ] && [ "$took" -lt 20 ] && [ "$asked" != COMPLETED ] ||
	{ say "  a removed login stayed connected"; failed=1; }
[ "$by_password" = COMPLETED ] && [ "$password_drops" -eq 0 ] ||
	{ say "  a device in by password was put off for a certificate it no longer used"; failed=1; }
[ "$phone_on" = COMPLETED ] && [ "$phone_took" -lt 20 ] && [ "$phone_off" != COMPLETED ] ||
	{ say "  a phone whose certificate was taken away stayed connected"; failed=1; }
[ "$removed" != COMPLETED ] || { say "  a removed login was still let in"; failed=1; }
if [ "$failed" -ne 0 ]; then
	sed 's/^/  apply: /' "$work/apply.log" | tail -6 >> "$out"
	sed 's/^/  plan: /' "$work/plan-again.log" | head -8 >> "$out"
	grep -v '^netcfgd: \[observe\]' "$work/apply-died.log" 2>/dev/null | tail -6 |
		sed 's/^/  apply after the kill: /' >> "$out"
	cat "$work/certificate.log" | sed 's/^/  certificate: /' >> "$out"
	tail -8 "$work/run/hostapd/wlan0.login/radius.log" 2>/dev/null | sed 's/^/  freeradius: /' >> "$out"
	tail -4 "$work/run/hostapd/wlan0.login/start.log" 2>/dev/null | sed 's/^/  start: /' >> "$out"
	grep -E 'EAP|CTRL-EVENT' "$work/sta-right.log" | tail -6 | sed 's/^/  sta: /' >> "$out"
	sed 's/^/  json: /' "$work/clients.json" | head -3 >> "$out"
	tail -5 "$work/daemon.log" | sed 's/^/  daemon: /' >> "$out"
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
