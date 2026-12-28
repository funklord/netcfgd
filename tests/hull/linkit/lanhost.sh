#!/bin/sh
# The LAN's host on the LinkIt switch's port 1, asked by drive.py through `hull
# exec` once router.sh has made netcfgd the router (project.md 10.1092): its
# switch.sh addresses taken away, a lease from the router's DHCP server, and
# then the router, its DNS, and the ISP's machine behind its NAT, by ping and by
# TCP. Says a line each, "ok ..." or "missed: ...", and ends "LANHOST-END".
#
#     sh /payload/lanhost.sh
#
# HOW IT STOPS: udhcpc gives up after its tries, every ping and nc has its own
# timeout, and `hull exec` is under drive.py's.
port=eth0
lease=/tmp/lease
said() { echo "$1 $2"; }
ip addr flush dev "$port"
rm -f "$lease"
udhcpc -i "$port" -n -q -t 8 -T 3 -s /payload/lease.sh > /tmp/udhcpc.log 2>&1
if [ -s "$lease" ]; then
	. "$lease"
	case "$ip" in
	192.168.7.5[0-9]) said ok "leased $ip, router $router, dns $dns" ;;
	*) said missed: "leased '$ip' outside 192.168.7.50-59, router $router, dns $dns" ;;
	esac
	[ "$router" = 192.168.7.1 ] && [ "$dns" = 192.168.7.1 ] &&
		said ok "the router and DNS server offered are 192.168.7.1" ||
		said missed: "the router offered '$router', the DNS server '$dns', not 192.168.7.1"
else
	said missed: "no lease: $(tail -3 /tmp/udhcpc.log | tr '\n' ' ')"
fi
if ping -c 3 -W 2 192.168.7.1 > /dev/null 2>&1; then
	said ok "the router answers ping on the LAN"
else
	said missed: "no answer from 192.168.7.1"
fi
# A name only the ISP's DNS server knows, asked of the router's: its forwarder
# is the WAN's DNS server, as its lease named it.
answer=$(nslookup wan.test 192.168.7.1 2>&1 | awk '/^Name:/ { n = 1 } n && /^Address/ { print $NF }' | head -1)
[ "$answer" = 198.51.100.7 ] && said ok "wan.test resolved through the router: $answer" ||
	said missed: "wan.test through the router: '$answer'"
if ping -c 3 -W 2 198.51.100.1 > /dev/null 2>&1; then
	said ok "the ISP's 198.51.100.1 answers ping through the router"
else
	said missed: "no answer from 198.51.100.1 through the router"
fi
back=$(echo "through the router" | timeout 15 nc -w 5 198.51.100.1 7000 2>&1 | head -1)
[ "$back" = "back:through the router" ] && said ok "TCP to 198.51.100.1:7000 through the router: '$back'" ||
	said missed: "TCP to 198.51.100.1:7000: '$back'"
echo LANHOST-END
