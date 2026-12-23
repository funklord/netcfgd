#!/bin/sh
# The machine of tests/hull/modem/run.sh for `(modem at)`: netcfgd and
# netcfgd-modem-at on hull's AT tty + USB ECM modem. APN is the first
# argument: `internet` is given a bearer, `refused` is turned down.
#
# The helper attaches the bearer over /dev/ttyACM0 and reports the card;
# netcfgd takes usb0's address by DHCP from the module (`config = "dhcp"`),
# as on a real ECM module. Checked by the kernel's word: the address and the
# default route on usb0, the resolver left alone with the plan saying why, a
# DNS question answered over the bearer,
# the card's ICCID in the report fragment. Lines `CHECK name ok|bad`.
#
# HOW IT STOPS: every wait is a counted loop; netcfgd and the helper go with
# the machine, the helper killed by TERM before.
apn=$1
# `context`: the device takes the cellular context's nameservers (10.1103), APN
# internet, and the interface takes a report's nameservers (`dns { }`).
mode=lease
if [ "$apn" = context ]; then
	mode=context
	apn=internet
fi
etc=/tmp/etc
# The default run directory, on a tmpfs of this machine's own: dhcpcd runs the
# installed hook without our environment, so the hook writes the lease to
# /run/netcfgd whatever NCFG_RUN_DIR says -- the arrangement its own header
# asks of a test -- and this machine's /run is not writable as it comes.
mount -t tmpfs tmpfs /run
run=/run/netcfgd
mkdir -p "$etc" "$run"
cat > "$etc/netcfgd.conf" <<CONF
global {
	dns { mode = "write_resolv_conf" }
}

device usb0 {
	modem {
		sim = ["socket"]
		apn = "$apn"
		resolvers = "$mode"
	}
}

interface usb0 {
	config = "dhcp"
	$( [ "$mode" = context ] && echo 'dns { }' )
}
CONF
export NCFG_CONFIG_DIR=$etc
check() { if [ "$1" -eq 0 ]; then echo "CHECK $2 ok"; else echo "CHECK $2 bad"; fi; }
for i in $(seq 1 20); do [ -e /dev/ttyACM0 ] && [ -d /sys/class/net/usb0 ] && break; sleep 0.5; done
ip link set usb0 up
# A resolver nobody gives, so only netcfgd writing the lease's can pass: the
# machine's own file is the host's, which names the same 10.0.0.1 as the
# lease hull gives.
printf 'nameserver 192.0.2.99\n' > /etc/resolv.conf
/payload/netcfgd > /tmp/daemon.log 2>&1 &
for i in $(seq 1 20); do [ -f "$run/modem/usb0" ] && break; sleep 0.5; done
echo "published: $(tr '\n' ' ' < "$run/modem/usb0" 2>/dev/null)"
sh /payload/netcfgd-modem-at monitor -p /dev/ttyACM0 -i usb0 -n 2 > /tmp/helper.log 2>&1 &
helper=$!

has_bearer() {
	ip -4 addr show dev usb0 | grep -q 'inet 10\.64\.64\.2/24' &&
		ip -4 route show default | grep -q 'via 10\.64\.64\.1 dev usb0'
}
up=1
for i in $(seq 1 140); do has_bearer && { up=0; break; }; sleep 0.5; done
echo "carrier: $(cat /sys/class/net/usb0/carrier 2>/dev/null)"
echo "addr: $(ip -4 -br addr show dev usb0)"
echo "route: $(ip -4 route show default | tr '\n' ' ')"
echo "card: $(tr '\n' ' ' 2>/dev/null < "$run/reported.d/usb0/modem-at")"
echo "lease: $(tr '\n' ' ' 2>/dev/null < "$run/reported/usb0")"
echo "resolv: $(grep -h nameserver /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
if [ "$apn" = refused ]; then
	sleep 3
	check "$(has_bearer && echo 1 || echo 0)" at-refused-has-no-address
	[ "$(cat /sys/class/net/usb0/carrier 2>/dev/null)" != 1 ]; check $? at-refused-has-no-carrier
else
	check "$up" at-bearer-configured
	python3 - > /tmp/dns.out 2>&1 <<'PY'
import socket, struct
q = struct.pack(">HHHHHH", 0x4e43, 0x100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(q, ("10.64.64.1", 53))
r = s.recv(512)
print("dns answered" if r[:2] == q[:2] else "dns wrong id")
PY
	grep -q '^dns answered$' /tmp/dns.out; check $? at-dns-over-bearer
	# **The resolver is left alone, by design** (doc/first-run.md, *No `dns {
	# }`*): a module's own DHCP offers resolvers that answer nothing on the
	# module measured, the working ones come with the PDP context, and an
	# interface takes its lease's only where it carries `dns { }`. So netcfgd
	# writes no resolver file, and its plan says why, naming the interface.
	sleep 3
	ln -sf /payload/netcfgd /tmp/ncfg
	if [ "$mode" = context ]; then
		# The context's resolver, and not the lease's dead ones (192.0.2.3, .4).
		for i in $(seq 1 60); do grep -q '^nameserver 10\.64\.64\.1$' /etc/resolv.conf && break; sleep 0.5; done
		grep -q '^nameserver 10\.64\.64\.1$' /etc/resolv.conf && ! grep -q '192\.0\.2\.[34]' /etc/resolv.conf
		check $? at-context-resolver-replaces-the-leases
		getent hosts example.com > /dev/null 2>&1 || python3 -c 'import socket; socket.getaddrinfo("example.com", 53)' > /dev/null 2>&1
		check $? at-names-resolve-over-the-bearer
	else
		grep -q '^nameserver 192\.0\.2\.99$' /etc/resolv.conf &&
			NCFG_CONFIG_DIR=$etc /tmp/ncfg plan 2>&1 | grep -q 'a lease on usb0 offered nameservers'
		check $? at-resolver-left-alone-and-said
	fi
	grep -q '^iccid=89010100000000000001$' "$run/reported.d/usb0/modem-at" 2>/dev/null
	check $? at-card-reported
fi
kill -TERM "$helper" 2>/dev/null
sed 's/^/helper: /' /tmp/helper.log | tail -25
tail -15 /tmp/daemon.log | sed 's/^/daemon: /'
echo "GUEST DONE"
