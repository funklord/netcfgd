#!/bin/sh
# A station logging in to an access point netcfgd runs, admitted or refused
# by fuzznet (project.md 10.954).
#
#   station --EAP-TTLS/PAP--> hostapd (netcfgd's access point)
#           --RADIUS, loopback--> FreeRADIUS (ends the TLS, on this host)
#           --exec--> ncfg login radius --> the daemon's fuzznet node
#
# netcfgd ends no TLS and speaks no EAP (0016); fuzznet keeps the logins and
# decides (its sec 1737). FreeRADIUS's configuration is written here by hand:
# netcfgd rendering it from the document is the next step, not this one.
# What is asserted:
#
#   - `ncfg login add`, `password` and `list` keep a login in fuzznet, and
#     `check` says what a station would get, for the wrong password and the
#     right one -- the control and the reading without a radio;
#   - a station with the wrong password is refused: something checks;
#   - with the right one it completes 802.1X, `ncfg wifi clients` names it
#     `alice` -- the inner name, carried out of the tunnel -- and the login's
#     `vlan=10` puts it in VLAN 10, which hostapd bridges into br-staff;
#   - once `ncfg login remove` has taken the login away, the same password is
#     refused: what the station is decided by is fuzznet's copy, live.
#
# Always exits 0 and reports through /verdict/login, as the other rigs do.
#
# HOW IT STOPS: every wait is bounded (the radios at 5 s, the daemon at 5 s,
# FreeRADIUS at 5 s, the access point at 20 s, each station at 30 s, the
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
mkdir -p "$work/etc/secrets" "$work/run" "$work/sta" "$work/fr/certs" "$work/fr/log" \
	"$work/fr/run"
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

secret=s3cret-shared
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

# The daemon first: its fuzznet node is where the logins are kept.
"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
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

# FreeRADIUS, ending the TLS here. A throwaway CA and server certificate.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=rig-ca \
	-keyout "$work/fr/certs/ca.key" -out "$work/fr/certs/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=radius.rig \
	-keyout "$work/fr/certs/server.key" -out "$work/fr/certs/server.csr" >/dev/null 2>&1
openssl x509 -req -days 2 -in "$work/fr/certs/server.csr" -CA "$work/fr/certs/ca.pem" \
	-CAkey "$work/fr/certs/ca.key" -CAcreateserial -out "$work/fr/certs/server.pem" \
	>/dev/null 2>&1
[ -s "$work/fr/certs/server.pem" ] || say "  openssl made no server certificate"

# `exec` gives its program only the request's attributes as its environment,
# so the run directory a test uses is put back by a wrapper; a daemon at the
# default /run/netcfgd needs none.
cat > "$work/fr/ncfg-login" <<WRAP
#!/bin/sh
NCFG_RUN_DIR=$work/run exec $build/ncfg login radius
WRAP
chmod 755 "$work/fr/ncfg-login"

# Written with WORK and SECRET as words, put in by sed after: the file is full
# of FreeRADIUS's own ${...}, which a shell heredoc would expand.
cat > "$work/fr/radiusd.conf" <<'CONF'
prefix = /usr
exec_prefix = /usr
sysconfdir = /etc
localstatedir = /var
sbindir = /usr/sbin
raddbdir = WORK/fr
confdir = ${raddbdir}
certdir = ${confdir}/certs
logdir = WORK/fr/log
run_dir = WORK/fr/run
db_dir = ${raddbdir}
libdir = /usr/lib/freeradius
pidfile = ${run_dir}/radiusd.pid
name = freeradius
max_request_time = 30
cleanup_delay = 5
max_requests = 256
hostname_lookups = no
log {
	destination = files
	file = ${logdir}/radius.log
	auth = yes
}
security {
	allow_core_dumps = no
	max_attributes = 200
	reject_delay = 0
	status_server = no
}
thread pool {
	start_servers = 2
	max_servers = 4
	min_spare_servers = 1
	max_spare_servers = 3
	max_requests_per_server = 0
}
client localhost {
	ipaddr = 127.0.0.1
	secret = SECRET
}
modules {
	eap {
		default_eap_type = ttls
		timer_expire = 60
		ignore_unknown_eap_types = no
		max_sessions = 64
		tls-config tls-common {
			private_key_file = ${certdir}/server.key
			certificate_file = ${certdir}/server.pem
			ca_file = ${certdir}/ca.pem
			cipher_list = "DEFAULT"
		}
		ttls {
			tls = tls-common
			virtual_server = "inner-tunnel"
		}
	}
	exec ncfg_login {
		wait = yes
		program = "WORK/fr/ncfg-login"
		input_pairs = request
		output_pairs = reply
		shell_escape = yes
	}
}
server default {
	listen {
		type = auth
		ipaddr = 127.0.0.1
		port = 18120
	}
	authorize {
		eap {
			ok = return
		}
	}
	authenticate {
		eap
	}
	post-auth {
		update reply {
			&User-Name := &session-state:User-Name
			&Tunnel-Type += &session-state:Tunnel-Type[*]
			&Tunnel-Medium-Type += &session-state:Tunnel-Medium-Type[*]
			&Tunnel-Private-Group-Id += &session-state:Tunnel-Private-Group-Id[*]
		}
	}
}
server inner-tunnel {
	authorize {
		ncfg_login
		if (ok || updated) {
			update control {
				&Auth-Type := Accept
			}
		}
	}
	authenticate {
	}
	post-auth {
		update outer.session-state {
			&User-Name := &request:User-Name
			&Tunnel-Type += &reply:Tunnel-Type[*]
			&Tunnel-Medium-Type += &reply:Tunnel-Medium-Type[*]
			&Tunnel-Private-Group-Id += &reply:Tunnel-Private-Group-Id[*]
		}
	}
}
CONF
sed -i "s|WORK|$work|g; s|SECRET|$secret|" "$work/fr/radiusd.conf"
freeradius -XC -d "$work/fr" > "$work/fr/check.log" 2>&1
fr_check=$?
[ "$fr_check" -eq 0 ] || say "  FreeRADIUS refused its configuration: $(grep -iE 'error|fail' "$work/fr/check.log" | head -3 | tr '\n' ' ')"
freeradius -X -d "$work/fr" > "$work/fr/debug.log" 2>&1 &
n=0
until grep -q 'Ready to process requests' "$work/fr/debug.log" 2>/dev/null || [ "$n" -gt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
grep -q 'Ready to process requests' "$work/fr/debug.log" && fr_up=1 || fr_up=0
say "FreeRADIUS: $([ "$fr_up" -eq 1 ] && echo ready || echo 'never ready')"

"$build/ncfg" apply > "$work/apply.log" 2>&1
say "ncfg apply rc=$?"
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
	eap=TTLS
	anonymous_identity="anonymous"
	identity="alice"
	password="$1"
	phase2="auth=PAP"
	ca_cert="$work/fr/certs/ca.pem"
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

# Revocation: the login gone, the same password refused.
L remove alice > "$work/remove.log" 2>&1
remove_rc=$?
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
[ "$fr_up" -eq 1 ] || { say "  FreeRADIUS did not come up"; failed=1; }
[ "$ap_up" -eq 1 ] || { say "  hostapd did not take the access point"; failed=1; }
[ "$wrong" != COMPLETED ] || { say "  the control failed: the wrong password was let in"; failed=1; }
[ "$rejected" -ge 1 ] || { say "  the control failed: no EAP failure for the wrong password"; failed=1; }
[ "$right" = COMPLETED ] || { say "  the station did not complete 802.1X"; failed=1; }
case "$key_mgmt" in *-EAP*) ;; *) say "  the station did not join by 802.1X"; failed=1 ;; esac
grep -q '"user":"alice"' "$work/clients.json" || { say "  the client list does not name alice"; failed=1; }
[ "$vlan_id" = 10 ] || { say "  the login's vlan=10 did not reach hostapd"; failed=1; }
[ "$master" = br-staff ] || { say "  wlan0.10 is not in br-staff"; failed=1; }
[ "$remove_rc" -eq 0 ] || { say "  ncfg login remove failed"; failed=1; }
[ "$removed" != COMPLETED ] || { say "  a removed login was still let in"; failed=1; }
if [ "$failed" -ne 0 ]; then
	sed 's/^/  apply: /' "$work/apply.log" | tail -6 >> "$out"
	grep -E 'ncfg_login|Login|reject|ERROR|Exec' "$work/fr/debug.log" | tail -14 |
		sed 's/^/  freeradius: /' >> "$out"
	grep -E 'EAP|CTRL-EVENT' "$work/sta-right.log" | tail -6 | sed 's/^/  sta: /' >> "$out"
	sed 's/^/  json: /' "$work/clients.json" | head -3 >> "$out"
	tail -5 "$work/daemon.log" | sed 's/^/  daemon: /' >> "$out"
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
