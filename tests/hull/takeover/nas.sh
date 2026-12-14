#!/bin/sh
# dl180g6-01 as it is today, then switched to netcfgd (project.md 10.884).
#
# Phase A: sysvinit has booted the image with ifupdown (eth0 by DHCP, eth1
# static) and iptables-persistent loading rules.v4 from rcS.d -- the box as
# system-notes captured it. Phase B: netcfgd installed the way the package
# would install it, given the translated document, and selected with
# netcfgd_select.sh; iptables-persistent retired by hand, which is the step
# the switcher does not do. The router probes both phases from outside;
# this checks what only the inside can see, then writes the verdict.
#
# Always exits 0 and reports through /verdict/nas.
#
# HOW IT STOPS: every wait is bounded (240 s at most); the listeners exit
# by themselves after twenty minutes; the machine ends with this.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
v=/verdict
out=$v/nas
: > "$out"
failed=0
say() { echo "$*" >> "$out"; echo "nas: $*"; }
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then say "ok   $1"; else say "FAIL $1 -- expected '$3', got '$2'"; failed=1; fi
}
gap() { # $1 what, $2 actual, $3 wanted: a known gap, reported and not failed
	if [ "$2" = "$3" ]; then say "ok   $1"; else say "GAP  $1 -- wanted '$3', got '$2'"; fi
}
waitfor() { n=0; while ! eval "$1" >/dev/null 2>&1 && [ "$n" -lt "$(($2 * 2))" ]; do sleep 0.5; n=$((n + 1)); done; eval "$1" >/dev/null 2>&1; }
from_router() { sed -n "s/^$2 //p" $v/router-$1; }

say "     pid 1: $(cat /proc/1/comm), $(cat /etc/devuan_version 2>/dev/null)"
say "     kernel $(uname -r); modules $(ls /lib/modules 2>&1 | tr '\n' ' '); nf_tables: $(modprobe nf_tables 2>&1 && echo loaded)"
# **sysv-rc or OpenRC under sysvinit**: the DL180s run the first, ml350 the
# second (doc/journal.md 10.845), and `hull-takeover-openrc` boots this payload
# on an image of that shape. Either way init reaches runlevel 2; OpenRC also
# records its own softlevel.
if ! waitfor '[ "$(runlevel 2>/dev/null | cut -d" " -f2)" = 2 ]' 120; then
	say "VERDICT bad: sysvinit never reached runlevel 2 ($(runlevel 2>&1))"
	exit 0
fi
rc=sysv-rc
if [ -d /run/openrc ]; then
	rc=openrc
	waitfor '[ -f /run/openrc/softlevel ]' 60
fi
say "     rc system: $rc"
python3 /payload/listen.py 22 2049 635 8443 &

# ---- Phase A, as the box is today.
waitfor 'ip -4 addr show eth0 | grep -q 10.0.0.11' 120
check "A: ifupdown's dhclient leased eth0 its reserved 10.0.0.11" \
	"$(ip -4 -br addr show eth0 | grep -o 10.0.0.11)" "10.0.0.11"
check "A: eth1 has its static storage address" "$(ip -4 -br addr show eth1 | grep -o 10.1.0.1/24)" "10.1.0.1/24"
check "A: iptables-persistent loaded rules.v4 at boot" "$(iptables -S INPUT | head -1)" "-P INPUT DROP"
ip -6 -o addr show dev eth0 scope link | awk '{ sub("/.*", "", $4); print $4 }' > $v/nas-ll
touch $v/nas-A-ready
if ! waitfor "[ -f $v/router-A-done ]" 240; then
	say "VERDICT bad: the router never probed phase A"
	exit 0
fi

# ---- Phase B: netcfgd, installed as the package installs it.
install -m 0755 /repo/c/netcfgd /usr/sbin/netcfgd
ln -sf /usr/sbin/netcfgd /usr/bin/ncfg
install -m 0755 /repo/packaging/sysvinit/netcfgd /etc/init.d/netcfgd
install -m 0755 /repo/packaging/sysvinit/netcfgd-wait-online /etc/init.d/netcfgd-wait-online
# Where the package puts it, and where the daemon looks to keep the managers it
# replaced down (10.1033).
install -m 0755 /repo/packaging/netcfgd_select.sh /usr/sbin/netcfgd_select.sh
# A filesystem that waits for the network, as the NAS's clients mount it.
# tmpfs stands in for NFS: what is tested is who mounts a `_netdev` line once
# ifupdown, whose if-up.d hook did it, is gone (10.890).
mkdir -p /mnt/netdev
echo "none /mnt/netdev tmpfs _netdev,size=1m 0 0" >> /etc/fstab
# dhcpcd's hook, which `make install` and the package place: without it
# netcfgd refuses to start dhcpcd, saying why (a lease's nameservers would
# never reach it). The rig's first run missed it, and the log said so.
install -d /usr/libexec/netcfgd
install -m 0755 /repo/packaging/hooks/dhcpcd-hook /usr/libexec/netcfgd/dhcpcd-hook
install -d /etc/netcfgd
install -m 0644 /payload/netcfgd.conf /etc/netcfgd/netcfgd.conf
ncfg plan > $v/nas-plan.txt 2>&1
check "B: the translated document compiles and plans" "$(grep -c 'error' $v/nas-plan.txt)" "0"
# Before the flush, iptables-nft's tables are still there: the plan names
# them, each with its family, as nft does -- `ip filter` and `ip6 filter`.
check "B: the plan names iptables' IPv4 table beside netcfgd's" \
	"$(grep -c '`ip filter/INPUT (input)' $v/nas-plan.txt)" "1"
check "B: and its IPv6 table, as another" \
	"$(grep -c 'ip6 filter/INPUT (input)' $v/nas-plan.txt)" "1"
# The firewall handover, by hand: netcfgd does not touch another program's
# table, so rules.v4 would go on filtering beside netcfgd's.
netfilter-persistent flush > $v/nas-flush.log 2>&1
if [ "$rc" = openrc ]; then
	# Out of whichever runlevels OpenRC put it in.
	for level in $(rc-update show -v 2>/dev/null | sed -n 's/^ *netfilter-persistent | *//p'); do
		rc-update del netfilter-persistent "$level" >> $v/nas-flush.log 2>&1
	done
else
	update-rc.d netfilter-persistent disable >> $v/nas-flush.log 2>&1
fi
# Where OpenRC had ifupdown: `boot` on one Devuan, `sysinit` on another, and
# on ml350 (10.966). netcfgd belongs in the same one.
level=$(rc-update show -v 2>/dev/null | sed -n 's/^ *networking | *\([a-z]*\).*/\1/p')
say "     ifupdown's runlevel: ${level:-none, sysv-rc}"
# Docker's base images ship a policy-rc.d that refuses every start, which no
# real machine has: it would make phase U's restart pass for the wrong reason,
# and the switch leaves a file that is somebody else's alone (10.1033).
rm -f /usr/sbin/policy-rc.d
sh /usr/sbin/netcfgd_select.sh netcfgd > $v/nas-select.log 2>&1
say "     select exited $?"
waitfor 'ip -4 addr show eth0 | grep -q 10.0.0.11 && ! pgrep -x dhclient' 120
check "B: no dhclient left from ifupdown" "$(pgrep -x dhclient | wc -l)" "0"
check "B: the switcher does not credit it to an absent NetworkManager" \
	"$(grep -c 'left behind by networkmanager' $v/nas-select.log)" "0"
check "B: netcfgd's DHCP client holds eth0's lease" "$(ip -4 -br addr show eth0 | grep -o 10.0.0.11)" "10.0.0.11"
check "B: eth1 keeps its storage address" "$(ip -4 -br addr show eth1 | grep -o 10.1.0.1/24)" "10.1.0.1/24"
check "B: netcfgd is running" "$(pgrep -x netcfgd | wc -l | tr -d ' ')" "1"
check "B: iptables holds no rules of its own now" "$(iptables -S INPUT | head -1)" "-P INPUT ACCEPT"
if [ "$rc" = openrc ]; then
	# The runlevels OpenRC reads, not /etc/rc?.d, which nothing reads here.
	check "B: netcfgd starts at boot, in the runlevel networking was in" \
		"$(rc-update show -v 2>/dev/null | grep -c "^ *netcfgd | *$level *\$")" "1"
	check "B: and netcfgd-wait-online beside it" \
		"$(rc-update show -v 2>/dev/null | grep -c "^ *netcfgd-wait-online | *$level *\$")" "1"
	check "B: ifupdown does not" "$(rc-update show 2>/dev/null | grep -c '^ *networking |')" "0"
	check "B: iptables-persistent does not" "$(rc-update show 2>/dev/null | grep -c '^ *netfilter-persistent |')" "0"
else
	# Start links only: `update-rc.d disable` turns an S link into a K link in
	# the same directory, so a disabled script is still listed there.
	check "B: netcfgd starts at boot, in rcS where networking was" \
		"$(ls /etc/rcS.d | grep -c '^S.*netcfgd$')" "1"
	# The order is the link numbers', which insserv computed from the headers.
	order=$(ls /etc/rcS.d | sed -n 's/^S[0-9]*//p' | grep -nxE 'netcfgd|netcfgd-wait-online|mountnfs.sh' | cut -d: -f2 | tr '\n' ' ')
	check "B: netcfgd, then netcfgd-wait-online, then mountnfs" "$order" "netcfgd netcfgd-wait-online mountnfs.sh "
	check "B: ifupdown does not" "$(ls /etc/rcS.d /etc/rc2.d | grep -c '^S.*networking$')" "0"
	check "B: iptables-persistent does not" "$(ls /etc/rcS.d /etc/rc2.d | grep -c '^S.*netfilter-persistent$')" "0"
fi
/etc/init.d/netcfgd-wait-online start > $v/nas-wait-online.log 2>&1
check "B: netcfgd-wait-online mounts the _netdev filesystem ifupdown's hook did" \
	"$(mountpoint -q /mnt/netdev && echo mounted || echo absent)" "mounted"
ncfg status > $v/nas-status.txt 2>&1
for f in /run/netcfgd/dhcpcd/* /run/netcfgd/udhcpc/*; do
	[ -f "$f" ] && { echo "== $f"; cat "$f"; } >> $v/nas-dhcp.txt 2>&1
done
ps -eo pid,args | grep -E '[d]hcpcd|[u]dhcpc|[d]hclient|[n]etcfgd' >> $v/nas-dhcp.txt 2>&1
cp /var/log/netcfgd.log $v/nas-netcfgd.log 2>/dev/null
check "B: netcfgd's log is kept under sysvinit" "$(test -s /var/log/netcfgd.log && echo kept)" "kept"

# ---- Phase U: what may bring ifupdown back, and netcfgd keeping it down
# (project.md 10.1033). Nothing here reads ifupdown's scripts: an upgrade is
# replayed through dpkg, a package's restart through invoke-rc.d, a NIC
# appearing through udev, and then something none of them foresees.
networking_at_boot() {
	if [ "$rc" = openrc ]; then
		rc-update show -v 2>/dev/null | grep -c '^ *networking | *[a-z]'
	else
		ls /etc/rcS.d /etc/rc2.d | grep -c '^S.*networking$'
	fi
}
ifupdown_holds() { grep -cv '^lo=' /run/network/ifstate 2>/dev/null || true; }
network_kept() { # $1 the phase
	check "$1: eth0 keeps 10.0.0.11" "$(ip -4 -br addr show eth0 | grep -o 10.0.0.11)" "10.0.0.11"
	check "$1: eth1 keeps 10.1.0.1/24" "$(ip -4 -br addr show eth1 | grep -o 10.1.0.1/24)" "10.1.0.1/24"
	check "$1: netcfgd still runs" "$(pgrep -x netcfgd | wc -l | tr -d ' ')" "1"
}
check "U: selecting netcfgd held ifupdown's hotplug rule off" \
	"$(head -n 1 /etc/udev/rules.d/*ifupdown*.rules 2>/dev/null | grep -c 'netcfgd: ifupdown hotplug')" "1"
check "U: and keeps packages from starting what it replaced" \
	"$(sed -n 2p /usr/sbin/policy-rc.d 2>/dev/null | grep -c '^# netcfgd:')" "1"
# U1: ifupdown upgraded. The installed package repacked from dpkg's own record
# -- files, control, maintainer scripts -- and installed over itself, which is
# dpkg's upgrade path: preinst upgrade, postinst configure OLD, triggers.
repack=/tmp/repack/ifupdown
mkdir -p $repack/DEBIAN
dpkg-query -s ifupdown | grep -v -e '^Status:' -e '^Conffiles:' -e '^ /' > $repack/DEBIAN/control
for part in preinst postinst prerm postrm conffiles triggers; do
	[ -f /var/lib/dpkg/info/ifupdown.$part ] && cp /var/lib/dpkg/info/ifupdown.$part $repack/DEBIAN/$part
done
dpkg -L ifupdown | while read -r f; do
	if [ -f "$f" ] || [ -L "$f" ]; then cp -a --parents "$f" $repack/; fi
done
dpkg-deb -b $repack /tmp/ifupdown.deb > $v/nas-repack.log 2>&1
dpkg -i /tmp/ifupdown.deb > $v/nas-upgrade.log 2>&1
say "     after ifupdown's upgrade: networking enabled at boot $(networking_at_boot) time(s)"
sh /usr/sbin/netcfgd_select.sh reassert > $v/nas-reassert.log 2>&1
say "     reassert exited $? ($(tr '\n' ' ' < $v/nas-reassert.log | cut -c1-200))"
check "U1: after ifupdown's upgrade and the hook, it does not start at boot" "$(networking_at_boot)" "0"
check "U1: and ifupdown holds no interface" "$(ifupdown_holds)" "0"
network_kept U1
# U2: a package's maintainer script restarting it, as connman's does.
invoke-rc.d networking restart > $v/nas-invoke.log 2>&1
sleep 2
check "U2: invoke-rc.d's restart is refused: no dhclient" "$(pgrep -x dhclient | wc -l | tr -d ' ')" "0"
check "U2: and ifupdown holds no interface" "$(ifupdown_holds)" "0"
network_kept U2
# U3: eth0 appearing, as udev's coldplug says at every boot.
udevadm trigger --action=add --subsystem-match=net --sysname-match=eth0 > $v/nas-udev.log 2>&1
udevadm settle --timeout=20 >> $v/nas-udev.log 2>&1
sleep 3
check "U3: udev's add for eth0 runs no ifup: no dhclient" "$(pgrep -x dhclient | wc -l | tr -d ' ')" "0"
network_kept U3
# U4: what no hook foresees -- enabled for boot and started by hand, past
# every guard. The daemon's own minute is what is left to catch it.
# Started in the background: ifupdown's start waits on its dhclient, which a
# NAK for the lease netcfgd holds keeps asking for a minute and more.
if [ "$rc" = openrc ]; then
	rc-update add networking "$level" > $v/nas-unforeseen.log 2>&1
	rc-service networking start >> $v/nas-unforeseen.log 2>&1 &
else
	update-rc.d networking enable > $v/nas-unforeseen.log 2>&1
	/etc/init.d/networking start >> $v/nas-unforeseen.log 2>&1 &
fi
waitfor 'pgrep -x dhclient' 30
check "U4: the control -- ifupdown really is back: dhclient runs" \
	"$([ "$(pgrep -x dhclient | wc -l)" -gt 0 ] && echo yes || echo no)" "yes"
waitfor '! pgrep -x dhclient && [ "$(networking_at_boot)" = 0 ]' 150
# What a rival that ran may have taken, netcfgd's client gets back.
waitfor 'ip -4 addr show eth0 | grep -q 10.0.0.11' 90
check "U4: the daemon stood it down again: no dhclient" "$(pgrep -x dhclient | wc -l | tr -d ' ')" "0"
check "U4: and not at boot" "$(networking_at_boot)" "0"
# Said when the daemon collects the check, on its next tick after it ends.
waitfor "grep -q 'came back: ' /var/log/netcfgd.log" 30
check "U4: and its log says what came back" \
	"$([ "$(grep -c 'came back: ' /var/log/netcfgd.log)" -gt 0 ] && echo said || echo silent)" "said"
network_kept U4
# U5, OpenRC only: a `started` record left from before the switch, nothing of
# it running -- the ml350's, 2026-12-14. It is cleared without running the
# script (ConnMan's relinks /etc/resolv.conf at every run), and is no alarm.
if [ "$rc" = openrc ]; then
	waitfor '! pgrep -f "netcfgd_select.sh reassert"' 60
	ln -sf /etc/init.d/networking /run/openrc/started/networking
	# Any run of the script, by any verb, leaves a mark.
	mv /etc/init.d/networking /etc/init.d/networking.real
	printf '#!/bin/sh\ntouch /tmp/networking-ran\nexec /etc/init.d/networking.real "$@"\n' > /etc/init.d/networking
	chmod 0755 /etc/init.d/networking
	rm -f /tmp/networking-ran
	sh /usr/sbin/netcfgd_select.sh reassert > $v/nas-stale.log 2>&1
	check "U5: a stale OpenRC record alone is no rival come back (exit 0)" "$?" "0"
	check "U5: and it is cleared" "$([ -e /run/openrc/started/networking ] && echo kept || echo cleared)" "cleared"
	check "U5: without running networking's script" "$([ -e /tmp/networking-ran ] && echo ran || echo not-run)" "not-run"
	mv -f /etc/init.d/networking.real /etc/init.d/networking
	network_kept U5
fi
cp /var/log/netcfgd.log $v/nas-netcfgd-U.log 2>/dev/null
ip -br addr > $v/nas-U-addr.txt 2>&1
ps -eo pid,args | grep -E '[d]hcpcd|[d]hclient|[n]etcfgd|[i]fup' >> $v/nas-U-addr.txt 2>&1
touch $v/nas-B-ready
if ! waitfor "[ -f $v/router-B-done ]" 240; then
	say "VERDICT bad: the router never probed phase B"
	exit 0
fi

for phase in A B; do
	check "$phase: ping on the LAN" "$(from_router $phase ping-lan)" open
	check "$phase: ping on the storage net" "$(from_router $phase ping-storage)" open
	check "$phase: ssh on the LAN" "$(from_router $phase ssh-lan)" open
	check "$phase: ssh on the storage net" "$(from_router $phase ssh-storage)" open
	check "$phase: NFS refused on the LAN" "$(from_router $phase nfs-lan)" closed
	check "$phase: NFS on the storage net" "$(from_router $phase nfs-storage)" open
	check "$phase: mountd on the storage net" "$(from_router $phase mountd-storage)" open
	check "$phase: IPv6 ping on the LAN" "$(from_router $phase ping-lan-v6)" open
	check "$phase: ssh over IPv6 on the LAN" "$(from_router $phase ssh-lan-v6)" open
	check "$phase: the admin desktop reaches ssh after a burst" "$(from_router $phase ssh-admin-after-burst)" open
done
check "A: UniFi closed (not the NAS role yet)" "$(from_router A unifi-lan)" closed
check "B: UniFi open (the NAS role)" "$(from_router B unifi-lan)" open
check "A: NFS over IPv6 on the LAN open, as rules.v6 left it" "$(from_router A nfs-lan-v6)" open
check "B: NFS over IPv6 on the LAN closed by the inet table" "$(from_router B nfs-lan-v6)" closed
check "A: the SSH guard drops a burst after 8 new connections" "$(from_router A ssh-burst-opened)" 7
check "B: the SSH guard drops a burst after 8 new connections" "$(from_router B ssh-burst-opened)" 7

if [ "$failed" -eq 0 ]; then say "VERDICT ok"; else say "VERDICT bad"; fi
exit 0
