#!/bin/sh
# A server's own rules.v4, in legacy iptables, imported into netcfgd and then
# booted (project.md 10.1057).
#
#     import.sh warm   as it is today, probed; netcfgd taken into use with no
#                      firewall; `ncfg firewall import take`; probed again
#     import.sh cold   the machine that leaves, started: netcfgd's firewall
#                      before the network, iptables-persistent after it loading
#                      the old rules again, as nobody disabled it
#
# **The probes have to say the same each time.** An import is right when what
# reached the machine still does and what did not still does not, the guard on
# ssh and IPv6 included -- not when its text looks right.
#
# Reports through /verdict/nas. HOW IT STOPS: every wait is bounded, and
# /verdict/stop or ten minutes ends what holds the machine up at the end.
set -u
PATH=/usr/sbin:/sbin:/usr/bin:/bin
half=$1
v=/verdict
out=$v/nas
: > "$out"
failed=0
say() { echo "$*" >> "$out"; echo "import: $*"; }
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then say "ok   $1"; else say "FAIL $1 -- expected '$3', got '$2'"; failed=1; fi
}
waitfor() { n=0; while ! eval "$1" >/dev/null 2>&1 && [ "$n" -lt "$(($2 * 2))" ]; do sleep 0.5; n=$((n + 1)); done; eval "$1" >/dev/null 2>&1; }
finish() {
	cp /var/log/netcfgd.log "$v/nas-import-$half.log" 2>/dev/null
	if [ "$failed" -eq 0 ]; then say "VERDICT ok"; else say "VERDICT bad"; fi
	n=0
	while [ ! -e $v/stop ] && [ "$n" -lt 600 ]; do sleep 1; n=$((n + 1)); done
	exit 0
}
probed() { # $1 the phase: the router probes it, against phase A
	ip -6 -o addr show dev eth0 scope link | awk '{ sub("/.*", "", $4); print $4 }' > $v/nas-ll
	touch "$v/nas-$1-ready"
	if ! waitfor "[ -f $v/router-$1-done ]" 300; then
		check "$1: the router probed" no yes
		finish
	fi
	[ "$1" = A ] && return
	while read -r what before; do
		check "$1: $what is as it was" "$(sed -n "s/^$what //p" "$v/router-$1")" "$before"
	done < $v/router-A
}
legacy() { iptables-legacy -w 10 -S "$1" 2>/dev/null | tr '\n' ' '; }

waitfor '[ -f /run/openrc/softlevel ]' 120
python3 /payload/listen.py 22 2049 635 8443 &

if [ "$half" = warm ]; then
	waitfor 'ip -4 addr show eth0 | grep -q 10.0.0.11' 120
	# The ml350's iptables is the legacy one; the image's default is the other.
	netfilter-persistent flush > $v/nas-flush.log 2>&1
	for one in iptables ip6tables; do
		$one-nft -P INPUT ACCEPT; $one-nft -F; $one-nft -X
		update-alternatives --set $one /usr/sbin/$one-legacy >> $v/nas-flush.log 2>&1
	done
	netfilter-persistent start >> $v/nas-flush.log 2>&1
	check "A: the old rules are legacy iptables'" "$(legacy INPUT | cut -d- -f2 | cut -c1-12)" "P INPUT DROP"
	probed A

	install -m 0755 /repo/c/netcfgd /usr/sbin/netcfgd
	ln -sf /usr/sbin/netcfgd /usr/bin/ncfg
	install -m 0755 /repo/packaging/sysvinit/netcfgd /etc/init.d/netcfgd
	install -m 0755 /repo/packaging/sysvinit/netcfgd-wait-online /etc/init.d/netcfgd-wait-online
	install -m 0755 /repo/packaging/netcfgd_select.sh /usr/sbin/netcfgd_select.sh
	install -d /usr/libexec/netcfgd /etc/netcfgd/conf.d
	install -m 0755 /repo/packaging/hooks/dhcpcd-hook /usr/libexec/netcfgd/dhcpcd-hook
	printf 'interface eth0 { config = "dhcp" }\ninterface eth1 { config = "10.1.0.1/24" }\n' \
		> /etc/netcfgd/netcfgd.conf
	rm -f /usr/sbin/policy-rc.d
	sh /usr/sbin/netcfgd_select.sh netcfgd > $v/nas-select.log 2>&1
	waitfor 'ip -4 addr show eth0 | grep -q 10.0.0.11 && ncfg status && [ -s /var/lib/netcfgd/standing.json ]' 120
	check "taking netcfgd into use leaves the firewall alone" "$(legacy INPUT | cut -c1-15)" "-P INPUT DROP -"

	waitfor 'ncfg firewall import | grep -q "^firewall {"' 60
	ncfg firewall import > $v/nas-imported.txt 2>&1
	check "nothing in rules.v4 is left out" "$(grep -c 'NOT CONVERTED' $v/nas-imported.txt)" "0"
	ncfg firewall import take > $v/nas-take.log 2>&1
	waitfor '[ "$(legacy INPUT)" = "-P INPUT ACCEPT " ]' 60
	check "switched, legacy iptables filters nothing" "$(legacy INPUT)" "-P INPUT ACCEPT "
	check "  and its SSH chain is gone" "$(legacy SSH)" ""
	ncfg confirm >> $v/nas-take.log 2>&1
	check "  with nothing left to do" "$(ncfg plan 2>&1 | head -1)" "nothing to do"
	probed B
	check "iptables-persistent still starts at boot: nobody disabled it" \
		"$(rc-update show -v 2>/dev/null | grep -c '^ *netfilter-persistent | *[a-z]')" "1"
	finish
fi

# ---- cold
waitfor 'ip -4 addr show eth0 | grep -q 10.0.0.11 && ncfg status' 180
# The order the log says things happened in, which is what a boot is for.
first=$(grep -n 'nftables.replace' /var/log/netcfgd.log | tail -n +1 | head -1 | cut -d: -f1)
link=$(grep -nE 'link.up|addr.add|backend.start' /var/log/netcfgd.log | tail -5 | head -1 | cut -d: -f1)
say "     netcfgd's log: firewall at line ${first:-none}, the network at ${link:-none}"
check "the firewall was up before any link, address or client" \
	"$(tac /var/log/netcfgd.log | awk '/nftables.replace/ { f = NR } /backend.start/ && !b { b = NR } END { print (f > b) ? "yes" : "no" }')" "yes"
# iptables-persistent comes late in this boot, after netcfgd and the mounts it
# waits for: a look before it has started proves nothing.
waitfor 'rc-status -a 2>/dev/null | grep netfilter-persistent | grep -q started' 120
check "iptables-persistent has started in this boot, after netcfgd" \
	"$(rc-status -a 2>/dev/null | grep netfilter-persistent | grep -c started)" "1"
waitfor '[ "$(legacy INPUT)" = "-P INPUT ACCEPT " ]' 60
check "  and the rules it loaded are out again" "$(legacy INPUT)" "-P INPUT ACCEPT "
taken() { grep -c 'firewall.replaces: iptables:filter/INPUT.*was in force beside it' /var/log/netcfgd.log; }
check "  taken out by netcfgd, once when imported and once now" "$(taken)" "2"
# Once more, to time it: x_tables tells nobody, so it is half a minute at most.
netfilter-persistent start > $v/nas-late.log 2>&1
began=$(cut -d. -f1 /proc/uptime)
waitfor '[ "$(taken)" = 3 ]' 60
check "loaded under a running netcfgd, they are out again" "$(taken) $(legacy INPUT)" "3 -P INPUT ACCEPT "
say "     after $(($(cut -d. -f1 /proc/uptime) - began)) s"
probed C

# And the way back, a boot later: the file taken away.
ncfg config rm firewall > $v/nas-back.log 2>&1
waitfor 'legacy INPUT | grep -q "INPUT DROP"' 60
check "the file taken away, rules.v4 is in force again" "$(legacy INPUT | cut -c1-15)" "-P INPUT DROP -"
check "  with the guard's two rules" "$(legacy SSH | grep -o 'name SSH_brute' | wc -l | tr -d ' ')" "2"
finish
