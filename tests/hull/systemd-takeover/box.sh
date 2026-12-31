#!/bin/sh
# A machine under systemd, from the manager it has to netcfgd, back, through a
# configuration that loses the network, and to netcfgd again.
#
# HOW IT STOPS: every wait is bounded.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
box=$1
manager=$2
v=/verdict
out=$v/$box
: > "$out"
failed=0
say() { echo "$*" >> "$out"; echo "$box: $*"; }
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then say "ok   $1"; else say "FAIL $1 -- expected '$3', got '$2'"; failed=1; fi
}
waitfor() { n=0; while ! eval "$1" >/dev/null 2>&1 && [ "$n" -lt "$(($2 * 2))" ]; do sleep 0.5; n=$((n + 1)); done; eval "$1" >/dev/null 2>&1; }
enabled() { systemctl is-enabled "$1" 2>/dev/null; }
reaches() { waitfor 'ping -c1 -W1 192.0.2.1' 45 && echo yes || echo no; }

waitfor 'systemctl is-system-running | grep -qE "running|degraded"' 120
# udev names the ports; the LAN's is the first of the two.
ports=$(for p in /sys/class/net/*/device; do basename "${p%/device}"; done | sort -V)
lan=$(echo "$ports" | sed -n 1p)
spare=$(echo "$ports" | sed -n 2p)
say "     $lan on the LAN, $spare on nothing"
rm -f /etc/resolv.conf
case "$manager" in
NetworkManager.service)
	# The image's slim Debian leaves Ethernet unmanaged unless it is said.
	printf '[main]\nplugins=keyfile\n[keyfile]\nunmanaged-devices=none\n' \
		> /etc/NetworkManager/conf.d/10-managed.conf
	;;
*)
	printf '[Match]\nName=%s\n[Network]\nDHCP=ipv4\n' "$lan" > /etc/systemd/network/10-lan.network
	echo 'nameserver 192.0.2.1' > /etc/resolv.conf
	;;
esac
systemctl unmask "$manager"
systemctl enable --now "$manager" > "$v/$box-setup.log" 2>&1
check "today: $manager has it on the network" "$(reaches)" yes
was=$(ip -4 -o addr show "$lan" | awk '{ print $4 }')
say "     on $was"

# Watched through the install, five times a second: its address, the gateway and
# a name (project.md 10.995). NetworkManager and networkd are both said to leave
# their links configured as they stop; this is where that is measured.
(
	end=$(($(date +%s) + 120))
	while [ "$(date +%s)" -lt "$end" ] && [ ! -e /tmp/watch-end ]; do
		a=$(ip -4 -o addr show "$lan" | grep -c " ${was%/*}/")
		p=$(ping -c1 -W1 192.0.2.1 > /dev/null 2>&1 && echo 1 || echo 0)
		g=$(timeout 2 getent hosts example.net > /dev/null && echo 1 || echo 0)
		echo "$(date +%T.%N | cut -c1-12) $a$p$g"
		sleep 0.2
	done > /tmp/watch
) &
watcher=$!
# Docker's images ship a policy-rc.d refusing every start, which no real
# machine has; netcfgd leaves one that is not its own alone (10.1033).
rm -f /usr/sbin/policy-rc.d
apt-get install -y --no-install-recommends /debs/*.deb "$v/netcfgd.deb" > "$v/$box-install.log" 2>&1
sleep 5
touch /tmp/watch-end
wait "$watcher"
cp /tmp/watch "$v/$box-watch"
# Whether the address itself stays is the client identity's (project.md
# 10.995): netcfgd's dhcpcd names itself by the hardware address, as
# NetworkManager does, so from NetworkManager it is kept, checked; networkd
# named itself by a DUID, so there it changes once, said. Where it changes,
# the instant of the change -- two samples, 0.4 s -- is that question's too.
kept=$([ "$(awk '{ print substr($2, 1, 1) }' /tmp/watch | grep -c 0)" = 0 ] && echo yes || echo no)
lost=$(awk '{ print substr($2, 2) }' /tmp/watch | grep -vc '^11$')
if [ "$kept" = no ] && [ "$lost" -le 2 ]; then lost=0; fi
check "install: the gateway and names all the way through" \
	"$lost $([ "$(wc -l < /tmp/watch)" -ge 20 ] && echo watched)" "0 watched"
if [ "$manager" = NetworkManager.service ]; then
	check "install: its address kept through it" "$kept" yes
else
	say "     its address kept through it: $kept"
fi
check "install: it says the network is its own now" \
	"$(grep -c "netcfgd is now this machine's network daemon" "$v/$box-install.log")" 1
check "install: netcfgd runs" "$(systemctl is-active netcfgd)" active
check "install: and starts at boot" "$(enabled netcfgd.service)" enabled
check "install: $manager is stopped" "$(systemctl is-active "$manager")" inactive
check "install: and masked" "$(enabled "$manager")" masked
waitfor 'ncfg plan 2>/dev/null | grep -qx "nothing to do"' 30
check "install: nothing left to do" "$(ncfg plan 2>/dev/null | head -1)" "nothing to do"
check "install: on the network" "$(reaches)" yes
waitfor 'getent hosts example.net' 20
check "install: names resolve" "$(getent hosts example.net | awk '{ print $1 }')" 192.0.2.1
check "install: the old client's route is gone" \
	"$(ip -4 route show default | grep -c 'default')" 1
check "install: packages may not start what it replaced" \
	"$(sed -n 2p /usr/sbin/policy-rc.d 2>/dev/null | grep -c '^# netcfgd:')" 1
# The daemon's check each minute (10.1033) under systemd: a unit state it could
# not clear would be stood down, alarmed and the clients rebound every minute.
sleep 150
check "install: two minutes on, nothing has come back" \
	"$(journalctl -b --no-pager -u netcfgd 2>/dev/null | grep -c 'came back: ')" 0
check "  and the check never failed" \
	"$(journalctl -b --no-pager 2>/dev/null | grep -c 'netcfgd_select.sh reassert failed')" 0
# The control: what replaced netcfgd's mask by hand is found within the minute.
systemctl unmask "$manager" > /dev/null 2>&1
waitfor "[ \"\$(systemctl is-enabled $manager 2>/dev/null)\" = masked ]" 90
check "  a mask taken off by hand is put back by the daemon" "$(enabled "$manager")" masked
# Said once the whole of it is done, which a loaded host takes its time over.
waitfor "journalctl -b --no-pager -u netcfgd | grep -q 'came back: '" 90
check "  and said" \
	"$([ "$(journalctl -b --no-pager -u netcfgd 2>/dev/null | grep -c 'came back: ')" -gt 0 ] && echo said || echo silent)" said

# What netcfgd made goes with it (10.1192): the port in a bridge of its own, and
# a firewall that lets no ping in, are what the next manager must not inherit.
mkdir -p /root/first.d && cp -a /etc/netcfgd/conf.d/. /root/first.d/
rm -f /etc/netcfgd/conf.d/*.conf
cat > /etc/netcfgd/conf.d/bridged.conf <<CONF
device br0 {
	bridge {
		members = ["$lan"]
	}
}
interface $lan {
	config = "null"
}
interface br0 {
	config = "dhcp"
}
firewall {
	input {
		policy = "drop"
		accept "established" {
			state = ["established", "related"]
		}
	}
}
CONF
ncfg apply --oneshot > "$v/$box-bridged.log" 2>&1
check "bridged: the port is in it" "$(waitfor "[ -e /sys/class/net/br0/brif/$lan ]" 30 && echo yes || echo no)" yes
check "bridged: on the network" "$(reaches)" yes

netcfgd_select.sh back > "$v/$box-back.log" 2>&1
check "back: it answers 0" "$?" 0
check "back: the bridge went, and let the port go" \
	"$([ -e /sys/class/net/br0 ] || [ -e "/sys/class/net/$lan/master" ] && echo there || echo gone)" gone
check "back: so did the firewall" "$(grep -c 'nftables.replace' "$v/$box-back.log")" 1
mkdir -p /root/none
check "back: and nothing of netcfgd's is left" \
	"$(ncfg plan --config-dir /root/none --factory-dir /root/none 2>/dev/null | head -1)" "nothing to do"
rm -f /etc/netcfgd/conf.d/*.conf
cp -a /root/first.d/. /etc/netcfgd/conf.d/
check "back: $manager runs" "$(systemctl is-active "$manager")" active
check "back: and starts at boot" "$(enabled "$manager")" enabled
check "back: netcfgd does not" "$(systemctl is-active netcfgd)" inactive
check "back: on the network" "$(reaches)" yes

cp -a /etc/netcfgd/conf.d /root/good.d
rm -f /etc/netcfgd/conf.d/*.conf
printf 'interface %s {\n\tconfig = "dhcp"\n}\n' "$spare" > "/etc/netcfgd/conf.d/interface-$spare.conf"
netcfgd_select.sh netcfgd --wait-online=15 > "$v/$box-bad.log" 2>&1
check "a bad configuration: it answers 1" "$?" 1
check "a bad configuration: $manager has it again" "$(systemctl is-active "$manager")" active
check "a bad configuration: on the network" "$(reaches)" yes

rm -f "/etc/netcfgd/conf.d/interface-${spare:?}.conf"
cp /root/good.d/*.conf /etc/netcfgd/conf.d/
netcfgd_select.sh netcfgd > "$v/$box-again.log" 2>&1
check "again: it answers 0" "$?" 0
check "again: on the network" "$(reaches)" yes
check "again: $manager is not" "$(systemctl is-active "$manager")" inactive

apt-get remove -y netcfgd > "$v/$box-remove.log" 2>&1
check "removed: $manager has it" "$(systemctl is-active "$manager")" active
check "removed: on the network" "$(reaches)" yes
journalctl -b --no-pager > "$v/$box-journal.log" 2>&1
if [ "$failed" = 0 ]; then say "VERDICT ok"; else say "VERDICT bad"; fi
exit 0
