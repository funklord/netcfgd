#!/bin/sh
# The machine of tests/hull/modem/run.sh: netcfgd and netcfgd-modem-mbim on
# hull's MBIM modem. APN is the first argument: `internet` is given a bearer,
# `refused` is turned down by the network.
#
# netcfgd is told only the APN, in the device's `modem` block, and configures
# wwan0 from the helper's report (`config = "reported"`). What is checked is
# the kernel's, not netcfgd's word: the address and the default route on
# wwan0, the network's nameserver in resolv.conf, a DNS question answered
# over the bearer, and the address and route gone once the helper has
# stopped. The lines `CHECK name ok|bad` are read by run.sh.
#
# HOW IT STOPS: every wait is a counted loop; netcfgd and the helper go with
# the machine, and the helper is stopped by TERM before that.
apn=$1
etc=/tmp/etc
run=/tmp/run
mkdir -p "$etc" "$run"
cat > "$etc/netcfgd.conf" <<CONF
global {
	dns { mode = "write_resolv_conf" }
}

device wwan0 {
	modem { apn = "$apn" }
}

interface wwan0 {
	config = "reported"
}
CONF
export NCFG_CONFIG_DIR=$etc NCFG_RUN_DIR=$run
check() { if [ "$1" -eq 0 ]; then echo "CHECK $2 ok"; else echo "CHECK $2 bad"; fi; }
for i in $(seq 1 20); do [ -e /dev/cdc-wdm0 ] && break; sleep 0.5; done
ip link set wwan0 up
/payload/netcfgd > /tmp/daemon.log 2>&1 &
for i in $(seq 1 20); do [ -f "$run/modem/wwan0" ] && break; sleep 0.5; done
echo "published: $(tr '\n' ' ' < "$run/modem/wwan0" 2>/dev/null)"
sh /payload/netcfgd-modem-mbim monitor -d /dev/cdc-wdm0 -i wwan0 -n 2 > /tmp/helper.log 2>&1 &
helper=$!

has_bearer() {
	ip -4 addr show dev wwan0 | grep -q 'inet 10\.64\.64\.2/24' &&
		ip -4 route show default | grep -q 'via 10\.64\.64\.1 dev wwan0'
}
up=1
for i in $(seq 1 40); do has_bearer && { up=0; break; }; sleep 0.5; done
echo "report: $(tr '\n' ' ' 2>/dev/null < "$run/reported/wwan0")"
echo "addr: $(ip -4 -br addr show dev wwan0)"
echo "route: $(ip -4 route show default | tr '\n' ' ')"
if [ "$apn" = refused ]; then
	sleep 3
	check "$(has_bearer && echo 1 || echo 0)" refused-has-no-address
	[ -s "$run/reported/wwan0" ]; check "$((1 - $?))" refused-has-no-report
	kill -0 "$helper" 2>/dev/null; check "$((1 - $?))" refused-helper-exited
else
	check "$up" bearer-configured
	# A DNS question to the network's nameserver, the only way out there is.
	python3 - > /tmp/dns.out 2>&1 <<'PY'
import socket, struct
q = struct.pack(">HHHHHH", 0x4e43, 0x100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(q, ("10.64.64.1", 53))
r = s.recv(512)
print("dns answered" if r[:2] == q[:2] else "dns wrong id")
PY
	grep -q '^dns answered$' /tmp/dns.out; check $? dns-over-bearer
	echo "resolv: $(grep -h nameserver /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
	[ "$(grep -h '^nameserver' /etc/resolv.conf 2>/dev/null)" = "nameserver 10.64.64.1" ]
	check $? resolver-is-the-networks
	kill -TERM "$helper" 2>/dev/null
	gone=1
	for i in $(seq 1 40); do
		if ! ip -4 addr show dev wwan0 | grep -q 'inet 10\.64\.64\.2' &&
			! ip -4 route show default | grep -q 'dev wwan0'; then gone=0; break; fi
		sleep 0.5
	done
	[ "$up" -eq 0 ] || gone=1
	check "$gone" stopped-helper-withdraws-bearer
fi
sed 's/^/helper: /' /tmp/helper.log
grep -iE 'wwan0|report|modem' /tmp/daemon.log | tail -20 | sed 's/^/daemon: /'
echo "GUEST DONE"
