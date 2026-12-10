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

apt-get install -y --no-install-recommends /debs/*.deb "$v/netcfgd.deb" > "$v/$box-install.log" 2>&1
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

netcfgd_select.sh back > "$v/$box-back.log" 2>&1
check "back: it answers 0" "$?" 0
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
