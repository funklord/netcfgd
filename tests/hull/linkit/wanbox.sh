#!/bin/sh
# The ISP on the LinkIt switch's port 2 (router.sh): 198.51.100.1, a documentation
# network that leads nowhere, leasing 198.51.100.50 to .59 by dnsmasq with
# itself as router and DNS server, answering `wan.test` as 198.51.100.7 and
# nothing else, and a TCP listener on port 7000 that answers each line with
# "back:" and the line, and writes who connected to /verdict/peers. The
# segment is its only NIC.
#
# HOW IT STOPS: dnsmasq and the listener end with the machine; it sleeps a
# bounded while, and the run stops it sooner.
port=eth0
ip link set "$port" up
ip addr add 198.51.100.1/24 dev "$port"
: > /verdict/peers
dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --interface="$port" --bind-interfaces \
	--dhcp-range=198.51.100.50,198.51.100.59,255.255.255.0,1h \
	--dhcp-option=3,198.51.100.1 --dhcp-option=6,198.51.100.1 \
	--address=/wan.test/198.51.100.7 --dhcp-leasefile=/tmp/leases --pid-file=/tmp/dnsmasq.pid \
	--log-facility=/tmp/dnsmasq.log --log-dhcp --log-queries
python3 -c '
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.1", 7000))
s.listen(4)
while True:
	c, peer = s.accept()
	c.settimeout(10)
	with open("/verdict/peers", "a") as f:
		f.write(peer[0] + "\n")
	try:
		line = c.makefile("rb").readline().rstrip(b"\n")
		c.sendall(b"back:" + line + b"\n")
	except OSError:
		pass
	c.close()
' &
echo "wanbox: up on $port" > /verdict/wanbox
sleep 1500
