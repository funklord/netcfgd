#!/bin/sh
# One of the holder's boxes, from how it runs today to netcfgd and back and
# there again, as somebody with a root shell and the package would do it
# (project.md 10.966).
#
# HOW IT STOPS: every wait is bounded, and /verdict/stop or an hour ends it.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
box=$1
v=/verdict
out=$v/$box
: > "$out"
failed=0
say() { echo "$*" >> "$out"; echo "$box: $*"; }
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then say "ok   $1"; else say "FAIL $1 -- expected '$3', got '$2'"; failed=1; fi
}
waitfor() { n=0; while ! eval "$1" >/dev/null 2>&1 && [ "$n" -lt "$(($2 * 2))" ]; do sleep 0.5; n=$((n + 1)); done; eval "$1" >/dev/null 2>&1; }

case "$box" in
ml350) lan=10.0.0.3 storage=10.1.0.5 others='10.1.0.1 10.1.0.3' before='connman networking ' ;;
nas) lan=10.0.0.11 storage=10.1.0.1 others='10.1.0.5 10.1.0.3' before='networking ' ;;
backup) lan=10.0.0.15 storage=10.1.0.3 others='10.1.0.1 10.1.0.5' before='networking ' ;;
esac
hostname "$box"
cat /sys/class/net/eth0/address > "$v/mac-$box"

jumbo() { # whether every other box takes a full frame over the storage net
	for other in $others; do
		waitfor "ping -c1 -W1 -M do -s 8972 $other" 40 || { echo "not $other"; return; }
	done
	echo all
}
starts_at_boot() { # the network managers the machine would start, in a line
	for one in connman netcfgd networking; do
		if [ -d /run/openrc ]; then
			rc-update show -v 2>/dev/null | grep -q "^ *$one | *[a-z]" && printf '%s ' "$one"
		else
			ls /etc/rcS.d /etc/rc2.d | grep -q "^S..$one\$" && printf '%s ' "$one"
		fi
	done
}
address() { ip -4 -o addr show "$1" | awk '{ sub("/.*", "", $4); print $4 }' | head -1; }
name() { getent hosts example.net | awk '{ print $1 }'; }

# What is true of the box whichever manager runs it.
the_box_works() { # $1 when
	check "$1: its reserved address" "$(address eth0)" "$lan"
	check "$1: its storage address" "$(address br-storage)" "$storage"
	check "$1: full 9000-byte frames to the other two" "$(jumbo)" all
	waitfor '[ "$(name)" = 203.0.113.1 ]' 20
	check "$1: names resolve" "$(name)" 203.0.113.1
	waitfor 'ping -c1 -W1 203.0.113.1' 20
	check "$1: the internet answers" "$(ping -c1 -W2 203.0.113.1 > /dev/null 2>&1 && echo yes)" yes
	check "$1: its firewall is in force" "$(iptables -S INPUT | head -1)" "-P INPUT DROP"
	if [ "$box" = ml350 ]; then
		check "$1: the NAS's files" "$(timeout 60 cat /mnt/nas/file 2>&1)" hello
	fi
}
netcfgd_runs_it() { # $1 when
	check "$1: one netcfgd" "$(pgrep -xc netcfgd)" 1
	check "$1: nobody else's DHCP client, and no ConnMan" "$(pgrep -xc 'dhclient|connmand')" 0
	waitfor 'ncfg plan 2>/dev/null | grep -qx "nothing to do"' 30
	check "$1: and nothing left to do" "$(ncfg plan 2>/dev/null | head -1)" "nothing to do"
	check "$1: it is what starts at boot" "$(starts_at_boot)" "netcfgd "
	check "$1: the ports carry what the bridge does" \
		"$(cat /sys/class/net/eth2/mtu /sys/class/net/eth3/mtu | tr '\n' ' ')" "9000 9000 "
}

if [ "${2:-}" = cold ]; then
	# Booted on netcfgd alone, from the disk the first half left.
	waitfor '[ "$(runlevel 2>/dev/null | cut -d" " -f2)" = 2 ]' 180
	waitfor "[ \"\$(ip -4 -o addr show eth0 | grep -c $lan/)\" = 1 ]" 60
	if [ "$box" = nas ]; then echo hello > /srv/nfs/file; fi
	if [ "$box" = ml350 ]; then
		# `_netdev` in fstab, which ifupdown's hook mounted and
		# netcfgd-wait-online now does.
		check "cold: the boot mounted the NAS" "$(mount | grep -c '^10.1.0.1:/ on /mnt/nas type nfs4')" 1
		# An NFSv4 server makes everybody wait to open a file for its first
		# 90 s, in case an old client comes back for its locks.
		waitfor 'timeout 5 grep -q hello /mnt/nas/file' 150
	fi
	the_box_works cold
	netcfgd_runs_it cold
	if [ "$failed" = 0 ]; then say "VERDICT ok"; else say "VERDICT bad"; fi
	exec sh /payload/hold.sh "$box"
fi

# ---- As it runs today.
waitfor '[ "$(runlevel 2>/dev/null | cut -d" " -f2)" = 2 ]' 180
waitfor "[ \"\$(ip -4 -o addr show eth0 | grep -c $lan/)\" = 1 ]" 120
if [ "$box" = ml350 ]; then waitfor "[ -f $v/ready-nas ]" 180; fi
sh /payload/setup.sh "$box" > "$v/$box-setup.log" 2>&1
touch "$v/ready-$box"
waitfor "[ -f $v/ready-nas ] && [ -f $v/ready-backup ] && [ -f $v/ready-ml350 ]" 240
the_box_works today
check "today: what starts at boot" "$(starts_at_boot)" "$before"
touch "$v/today-$box"
waitfor "[ -f $v/today-nas ] && [ -f $v/today-backup ] && [ -f $v/today-ml350 ]" 240

# ---- The package, and nothing else. On ml350 what it was using is
# watched through the switch and for five minutes after it, which at the
# router's 2-minute lease is several renewals (continuity.sh).
if [ "$box" = ml350 ]; then sh /payload/continuity.sh start; fi
# Docker's base images ship a policy-rc.d refusing every start, which none of
# these machines has; netcfgd leaves one that is not its own alone (10.1033).
rm -f /usr/sbin/policy-rc.d
apt-get install -y /debs/*.deb "$v/netcfgd.deb" > "$v/$box-install.log" 2>&1
check "install: packages may not start what it replaced" \
	"$(sed -n 2p /usr/sbin/policy-rc.d 2>/dev/null | grep -c '^# netcfgd:')" 1
check "install: ifupdown's hotplug rule is held off" \
	"$(head -n 1 /etc/udev/rules.d/*.rules 2>/dev/null | grep -c 'netcfgd: ifupdown hotplug')" \
	"$(grep -lE 'ifupdown-hotplug|net\.agent|ifup@' /lib/udev/rules.d/*.rules /usr/lib/udev/rules.d/*.rules 2>/dev/null | xargs -n1 basename 2>/dev/null | sort -u | wc -l)"
check "install: it says the network is its own now" \
	"$(grep -c "netcfgd is now this machine's network daemon" "$v/$box-install.log")" 1
check "install: the window may change what it wrote: a file of eth0's own" \
	"$(ls /etc/netcfgd/conf.d/interface-eth0.conf)" /etc/netcfgd/conf.d/interface-eth0.conf
cp -a /etc/netcfgd/conf.d /root/good.d
cat /etc/netcfgd/netcfgd.conf /etc/netcfgd/conf.d/*.conf > "$v/$box-netcfgd.conf"
the_box_works install
netcfgd_runs_it install
check "install: the old client's route is gone" "$(ip -4 route show default proto boot | wc -l)" 0
check "install: a fixed address it took over is its own now" \
	"$(ip addr show br-storage | grep -c "inet $storage/24 .*proto 0x6e")" 1
if [ "$box" = ml350 ]; then
	sh /payload/continuity.sh check 300 > "$v/$box-continuity.log" 2>&1
	check "install: the connection, the NAS and names kept through it" \
		"$(tail -1 "$v/$box-continuity.log")" kept
fi
# A new installation answers the netcfgd group, with no step after it
# (project.md 10.994): a member reads and is not refused a laptop request; a
# root one is root's, reached by the window's administrator mode; somebody
# outside the group reaches nothing.
useradd -m -G netcfgd member > /dev/null 2>&1
useradd -m outsider > /dev/null 2>&1
as() { su -s /bin/sh "$1" -c "$2" 2>&1; }
# Each asked of the daemon itself: `ncfg status` reads the kernel by itself and
# answers anybody, so it says nothing about who may ask.
check "install: a member of the netcfgd group reads, as installed" \
	"$(as member 'ncfg config list' | grep -c 'netcfgd.conf')" 1
check "install: and a laptop request reaches the daemon" \
	"$(as member 'ncfg wifi scan eth0' | grep -c -E 'not permitted|may not look|supplicant')" 1
check "install: and it was not a refusal" \
	"$(as member 'ncfg wifi scan eth0' | grep -c -E 'not permitted|may not look')" 0
check "install: a root request is root's" "$(as member 'ncfg reload' | grep -c 'not permitted')" 1
check "install: somebody outside the group may not look" \
	"$(as outsider 'ncfg config list' | grep -c 'may not look')" 1
touch "$v/installed-$box"
waitfor "[ -f $v/installed-nas ] && [ -f $v/installed-backup ] && [ -f $v/installed-ml350 ]" 600

# ---- One at a time from here, or a test of one box's network fails on
# another's being away.
case "$box" in
backup) waitfor "[ -f $v/round-nas ]" 400 ;;
ml350) waitfor "[ -f $v/round-backup ]" 800 ;;
esac
netcfgd_select.sh back > "$v/$box-back.log" 2>&1
check "back: it answers 0" "$?" 0
the_box_works back
check "back: no netcfgd" "$(pgrep -xc netcfgd)" 0
check "back: what started at boot before does again" "$(starts_at_boot)" "$before"

# ---- A configuration that loses the network, made by hand.
rm -f /etc/netcfgd/conf.d/*.conf
printf 'interface eth1 {\n\tconfig = "dhcp"\n}\n' > /etc/netcfgd/conf.d/interface-eth1.conf
netcfgd_select.sh netcfgd --wait-online=15 > "$v/$box-bad.log" 2>&1
check "a bad configuration: it answers 1" "$?" 1
the_box_works "a bad configuration, after going back by itself"
check "a bad configuration: what starts at boot" "$(starts_at_boot)" "$before"

# ---- And the good one again.
rm -f /etc/netcfgd/conf.d/interface-eth1.conf
cp /root/good.d/*.conf /etc/netcfgd/conf.d/
netcfgd_select.sh netcfgd > "$v/$box-again.log" 2>&1
check "again: it answers 0" "$?" 0
the_box_works again
netcfgd_runs_it again

case "$box" in
nas) echo 'tmpfs /srv/nfs tmpfs size=1m 0 0' >> /etc/fstab ;;
ml350)
	umount /mnt/nas
	echo '10.1.0.1:/ /mnt/nas nfs _netdev,vers=4,hard 0 0' >> /etc/fstab
	;;
esac
cp /var/log/netcfgd.log "$v/$box-netcfgd.log"
if [ "$failed" = 0 ]; then say "VERDICT ok"; else say "VERDICT bad"; fi
sync
touch "$v/round-$box"
exec sh /payload/hold.sh "$box"
