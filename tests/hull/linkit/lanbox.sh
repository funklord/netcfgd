#!/bin/sh
# The machine on the LinkIt switch's port 1 (tests/hull/linkit/switch.sh): an
# address in the router's LAN, 192.168.1.50, and one in VLAN 3's, 192.168.33.2,
# both untagged on the port, so that which of them the router reaches is the
# switch's VLANs and nothing of this machine's. The segment is its only NIC,
# so nothing it sends can leave by hull's NAT instead: router.sh's LAN host
# (lanhost.sh) is this machine too, asked later through `hull exec`.
#
# HOW IT STOPS: it sleeps a bounded while; the run stops the machine sooner.
port=eth0
ip link set "$port" up
ip addr add 192.168.1.50/24 dev "$port"
ip addr add 192.168.33.2/24 dev "$port"
echo "lanbox: up on $port" > /verdict/lanbox
sleep 1500
