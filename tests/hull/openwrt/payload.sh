#!/bin/sh
# netcfgd under OpenWrt's procd (doc/journal.md 10.672).
#
# The shipped init script, `packaging/procd/netcfgd`, as an OpenWrt package
# would install it, and these, each with what makes it mean something:
#
#   - the program can be run at all on a machine this small (10.740);
#   - procd starts it and lists it running, and the address its document
#     asks for appears on a device netcfgd created;
#   - killed with -9, procd starts another, which is the `respawn` the script
#     is the whole supervision policy for;
#   - an edit to the file alone is applied, by the daemon's inotify watch;
#   - `/etc/init.d/netcfgd reload` applies a second edit, through `ncfg reload`;
#   - **an edit made the moment procd respawns the daemon is applied** --
#     which it was not before 10.672: the daemon compiled before its watch
#     was open, and an edit between the two was lost until the next one;
#   - `stop` takes the process away and leaves the address, since a stop
#     holds (0134);
#   - the fuzznet store is root's, `/root/.local/share/fuzznet`, named by the
#     init script (10.677) -- procd's HOME=/ would otherwise put it at
#     `//.local/share/fuzznet`, where a fuzznetd from root's shell never looks
#     -- and the node's key is the same after procd respawns the daemon;
#   - and it serves that store, its socket in /run/netcfgd (0311).
#
# Always exits 0 and reports through /verdict/openwrt. BusyBox's `sleep`
# takes whole seconds, which is why every wait here counts them.
#
# HOW IT STOPS: every wait is bounded (ubus at 40 s, each change at 20 s),
# the steps are a fixed list, and the vm takes procd and netcfgd with it.
out=/verdict/openwrt
: > "$out"
say() { echo "$*" >> "$out"; echo "openwrt: $*"; }
address() { ip addr show dev dummy0 2>/dev/null | grep -o 'inet [0-9.]*' | tr '\n' ' '; }
wait_for() { # $1 the address; prints the seconds it took, or "never"
	n=0
	until ip addr show dev dummy0 2>/dev/null | grep -q "inet $1/" || [ $n -gt 20 ]; do
		sleep 1
		n=$((n + 1))
	done
	[ $n -gt 20 ] && echo never || echo $n
}
failed=0
# What a machine this size has left, which fuzznet's pressure reads too.
memory() { awk '/^(MemAvailable|Cached|Shmem|Slab):/ { printf "%s %d kB  ", $1, $2 }' /proc/meminfo; }

say "pid 1 is $(cat /proc/1/comm); $(grep DISTRIB_RELEASE /etc/openwrt_release)"
n=0
until ubus call service list >/dev/null 2>&1 || [ $n -gt 40 ]; do sleep 1; n=$((n + 1)); done
ubus call service list >/dev/null 2>&1 || { say "VERDICT bad: procd's ubus never answered"; exit 0; }
# The module of the kernel that runs: hull's own, which it brings with it, and
# the host's, handed over beside this file, where that is what booted.
dummy=$(find /usr/lib/modules /lib/modules -name dummy.ko 2>/dev/null | grep "/$(uname -r)/" | head -1)
insmod "${dummy:-/payload/dummy.ko}" 2>> "$out"
say "kernel $(uname -r), dummy from ${dummy:-the host}"

mkdir -p /etc/netcfgd
printf 'device dummy0 {\n\tkind = "dummy"\n}\ninterface dummy0 {\n\tconfig = "192.0.2.1/32"\n}\n' \
	> /etc/netcfgd/netcfgd.conf
# **From the package, by the guest's own apk** (10.813): OpenWrt 25.12 has no
# opkg, so this is the package a router on it installs. Unsigned, and from a
# file, so `--allow-untrusted` and no network. What it must not do is enable
# or start anything (10.750), and what it lays down is asked of apk itself.
# A root in RAM is one apk will not add a package from a file to without being
# told, since a reboot would lose it: hull-malta's initramfs. A router's root is
# its flash, and this tier's is a block device, so neither needs it (10.813).
force=
[ -e /payload/ramdisk-root ] && force=--force-non-repository
if apk add --allow-untrusted --no-network $force /payload/netcfgd.apk >> "$out" 2>&1; then
	listed=$(apk info -e netcfgd 2>/dev/null)
	owner=$(ls -ln /usr/sbin/netcfgd 2>/dev/null | awk '{print $3":"$4}')
	keep=$(ls -l /lib/upgrade/keep.d/netcfgd 2>/dev/null | cut -c1-10)   # BusyBox: no stat -c
	enabled=$(ls /etc/rc.d 2>/dev/null | grep -c netcfgd)
	running=$(pidof netcfgd >/dev/null 2>&1 && echo yes || echo no)
	say "installed by apk: listed ${listed:-not}; /usr/sbin/netcfgd owned $owner; keep list $keep; enabled $enabled; running $running"
	[ "$listed" = netcfgd ] && [ "$owner" = 0:0 ] && [ "$keep" = -rw-r--r-- ] && [ "$enabled" = 0 ] &&
		[ "$running" = no ] || failed=1
else
	say "VERDICT bad: apk would not install the package"
	exit 0
fi

# Whether the program can be run at all on a machine this size, asked directly:
# the kernel refuses a program whose segments outgrow the machine, and procd
# then has nothing to report but a respawn.
ran=$(/usr/sbin/netcfgd --version 2>&1 | head -1)
say "$(grep MemTotal /proc/meminfo | tr -s ' '); the program says: ${ran:-nothing}"
[ -n "$ran" ] || failed=1

/etc/init.d/netcfgd start
took=$(wait_for 192.0.2.1)
listed=$(ubus call service list '{"name":"netcfgd"}' 2>/dev/null | grep -c '"running": true')
say "started by procd: listed running $listed time(s), dummy0 $(address)after $took s"
[ "$took" != never ] && [ "$listed" -ge 1 ] || failed=1

n=0
until [ -s /run/netcfgd/node ] || [ $n -gt 20 ]; do sleep 1; n=$((n + 1)); done
store=$(sed -n 's/^store=//p' /run/netcfgd/node 2>/dev/null)
key=$(sed -n 's/^key=//p' /run/netcfgd/node 2>/dev/null)
# `ls`, because this BusyBox is built without `stat`.
mode=$(ls -ld /root/.local/share/fuzznet 2>/dev/null | cut -c1-10)
say "fuzznet store: ${store:-none}, mode ${mode:-absent}, key ${key:-none}"
[ "$store" = /root/.local/share/fuzznet ] && [ "$mode" = drwx------ ] && [ -n "$key" ] || failed=1

# And it serves that store (decision 0311): fuzznet's socket in the run
# directory, named by the store's `face` (10.683, 10.684).
n=0
until [ -S /run/netcfgd/fuzznet.sock ] || [ $n -gt 20 ]; do sleep 1; n=$((n + 1)); done
face=$(cat /root/.local/share/fuzznet/face 2>/dev/null)
say "serving: socket $([ -S /run/netcfgd/fuzznet.sock ] && echo there || echo absent), face ${face:-none}"
[ -S /run/netcfgd/fuzznet.sock ] && [ "$face" = /run/netcfgd/fuzznet.sock ] || failed=1

say "running: $(memory) netcfgd $(awk '/^VmRSS/ { print $2 }' /proc/$(pidof netcfgd)/status 2>/dev/null) kB"
first=$(pidof netcfgd)
kill -9 "$first"
# A pid that stays, as a fork of the daemon just killed can be seen by that name
# for a moment and then be gone: that read as procd starting nothing (10.740).
n=0
second=
while [ $n -le 20 ]; do
	seen=$(pidof netcfgd)
	sleep 1
	n=$((n + 1))
	if [ -n "$seen" ] && [ "$seen" != "$first" ] && [ "$(pidof netcfgd)" = "$seen" ]; then
		second=$seen
		break
	fi
done
say "killed $first; procd started ${second:-nothing} after $n s"
[ -n "$second" ] && [ "$second" != "$first" ] || failed=1
n=0
until [ "$(sed -n 's/^key=//p' /run/netcfgd/node 2>/dev/null)" = "$key" ] || [ $n -gt 20 ]; do
	sleep 1
	n=$((n + 1))
done
again=$(sed -n 's/^key=//p' /run/netcfgd/node 2>/dev/null)
say "the respawned daemon's key: ${again:-none}, $([ "$again" = "$key" ] && echo the same || echo DIFFERENT)"
[ -n "$key" ] && [ "$again" = "$key" ] || failed=1

# The race: the edit as soon as the new pid is there, no wait at all.
kill -9 "$second"
# Spinning rather than sleeping, since this step is the race, and counted, so
# a daemon that never comes back fails the step rather than holding the vm.
n=0
until { [ -n "$(pidof netcfgd)" ] && [ "$(pidof netcfgd)" != "$second" ]; } || [ $n -gt 20000 ]; do
	n=$((n + 1))
done
sed -i 's#192.0.2.1/#192.0.2.2/#' /etc/netcfgd/netcfgd.conf
took=$(wait_for 192.0.2.2)
say "an edit as procd respawns it: dummy0 $(address)after $took s"
[ "$took" != never ] || failed=1

n=0
until /usr/bin/ncfg status >/dev/null 2>&1 || [ $n -gt 20 ]; do sleep 1; n=$((n + 1)); done
sed -i 's#192.0.2.2/#192.0.2.3/#' /etc/netcfgd/netcfgd.conf
took=$(wait_for 192.0.2.3)
say "an edit alone: dummy0 $(address)after $took s"
[ "$took" != never ] || failed=1

sed -i 's#192.0.2.3/#192.0.2.4/#' /etc/netcfgd/netcfgd.conf
said=$(/etc/init.d/netcfgd reload 2>&1 | head -1)
took=$(wait_for 192.0.2.4)
say "reload ($said): dummy0 $(address)after $took s"
[ "$took" != never ] || failed=1

# A later build over the running one: the new program runs, and what the old one
# put on the machine is there throughout (project.md 10.969).
if [ -e /payload/netcfgd-next.apk ]; then
	before=$(pidof netcfgd)
	apk add --allow-untrusted --no-network $force /payload/netcfgd-next.apk >> "$out" 2>&1
	# The old one gone, and one that is no init script of the same name: it
	# has netcfgd's socket in its run directory again.
	n=0
	lost=no
	until { [ ! -d "/proc/$before" ] && /usr/bin/ncfg status > /dev/null 2>&1; } || [ $n -gt 30 ]; do
		address | grep -q 192.0.2.4 || lost=yes
		sleep 1
		n=$((n + 1))
	done
	say "upgraded to $(apk list -I netcfgd 2>/dev/null | cut -d' ' -f1): process $before, then $(pidof netcfgd) after $n s; address lost meanwhile $lost"
	[ ! -d "/proc/$before" ] && [ -n "$(pidof netcfgd)" ] && [ "$lost" = no ] || failed=1
fi

/etc/init.d/netcfgd stop
n=0
while [ -n "$(pidof netcfgd)" ] && [ $n -lt 15 ]; do sleep 1; n=$((n + 1)); done
left=$(pidof netcfgd)
say "stopped: process ${left:-gone}, dummy0 $(address)"
[ -z "$left" ] && address | grep -q 192.0.2.4 || failed=1

# This kernel has no nf_tables, so every observation fails to open netfilter.
# Each daemon says so once (10.672 found it said on every pass): no process
# may have said it twice. `hull-malta`'s kernel has it, so there is no note to count.
repeated=$(logread 2>/dev/null | grep 'no netfilter socket' |
	sed -n 's/.*netcfgd\[\([0-9]*\)\].*/\1/p' | sort | uniq -c | awk '$1 > 1' | wc -l)
noted=$(logread 2>/dev/null | grep -c 'no netfilter socket')
say "the no-netfilter note: $noted line(s), $repeated process(es) saying it twice"
[ -e /payload/kernel-has-netfilter ] || [ "$noted" -ge 1 ] || failed=1
[ "$repeated" -eq 0 ] || failed=1

# Removal takes what the package laid down and leaves the person's configuration,
# which the package never carried (10.813). Not where something runs after this
# file with the package still wanted: hull-malta's guest.sh, which says so.
if [ ! -e /payload/keep-installed ]; then
	apk del netcfgd > /dev/null 2>&1
	gone=$( [ -e /usr/sbin/netcfgd ] || [ -e /etc/init.d/netcfgd ] && echo no || echo yes)
	kept=$( [ -s /etc/netcfgd/netcfgd.conf ] && echo yes || echo no)
	say "removed by apk: program and init script gone $gone; configuration kept $kept; listed $(apk info -e netcfgd 2>/dev/null | wc -l)"
	[ "$gone" = yes ] && [ "$kept" = yes ] || failed=1
fi

if [ "$failed" -ne 0 ]; then
	logread 2>/dev/null | grep -E 'netcfgd|procd|oom|Out of memory' |
		grep -v 'no netfilter socket' | tail -24 | sed 's/^/  log: /' >> "$out"
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
