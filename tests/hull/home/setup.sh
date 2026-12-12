#!/bin/sh
# What the boxes run beside the network, as the holder's do: a share on the
# NAS, mounted on the desktop over the storage net, and Docker's rules.
#
# HOW IT STOPS: every wait is bounded.
PATH=/usr/sbin:/sbin:/usr/bin:/bin
case "$1" in
nas)
	mkdir -p /srv/nfs && mount -t tmpfs tmpfs /srv/nfs && echo hello > /srv/nfs/file
	echo "/srv/nfs 10.1.0.0/24(rw,fsid=0,no_subtree_check,no_root_squash)" >> /etc/exports
	service nfs-kernel-server restart > /dev/null 2>&1
	;;
ml350)
	modprobe br_netfilter
	sysctl -qw net.bridge.bridge-nf-call-iptables=1 net.ipv4.ip_forward=1
	iptables -N DOCKER-USER && iptables -A DOCKER-USER -j RETURN
	iptables -N DOCKER && iptables -P FORWARD DROP
	iptables -A FORWARD -j DOCKER-USER && iptables -A FORWARD -o docker0 -j DOCKER
	ip link add docker0 type bridge && ip addr add 172.17.0.1/16 dev docker0
	# The box's eth1 has no cable. The rig's has a link and no DHCP, where
	# ConnMan takes a link-local address and a default route that sends "the
	# internet" out of it -- which the real box never has (10.993). So ConnMan
	# leaves it alone here, as it does a port with no carrier there: restarted
	# before anything is mounted or watched, and waited for.
	sed -i 's/^NetworkInterfaceBlacklist = /&eth1,/' /etc/connman/main.conf
	rc-service connman restart > /dev/null 2>&1
	ip addr flush dev eth1 2> /dev/null
	n=0
	until ip -4 route show default | grep -q '^default via 10.0.0.1 dev eth0' &&
		! ip -4 route show default | grep -q 'dev eth1' || [ "$n" -ge 60 ]; do
		ip -4 route del default dev eth1 2> /dev/null
		sleep 1
		n=$((n + 1))
	done
	mkdir -p /mnt/nas
	timeout 60 mount -t nfs -o vers=4,hard 10.1.0.1:/ /mnt/nas
	cat /mnt/nas/file
	;;
esac
