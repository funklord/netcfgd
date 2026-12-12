#!/bin/sh
# A laptop on wifi given the package by somebody who reads what it prints
# (project.md 10.970): the two commands it names, with a wrong passphrase first;
# a cable put in; back to NetworkManager; and netcfgd again.
#
#     payload.sh hands-on    the laptop as it is today, left up for an hour
#
# HOW IT STOPS: every wait is bounded; by hand, /verdict/stop or an hour.
set -u
v=/verdict
out=$v/laptop
: > "$out"
failed=0
. /payload/setup.sh > "$v/setup.log" 2>&1
if [ "${1:-}" = hands-on ]; then
	touch "$v/ready"
	n=0
	while [ ! -e "$v/stop" ] && [ "$n" -lt 3600 ]; do sleep 1; n=$((n + 1)); done
	exit 0
fi
say() { echo "$*" >> "$out"; echo "$*"; }
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then say "ok   $1"; else say "FAIL $1 -- expected '$3', got '$2'"; failed=1; fi
}
reaches() { waitfor 'ping -c1 -W1 192.0.2.1' 60 && echo yes || echo no; }
names() { waitfor 'getent hosts example.net' 30; getent hosts example.net | awk '{ print $1 }'; }
way_out() { ip -4 route show default | sort -t' ' -k1 | awk '{ m = 0; for (i = 1; i < NF; i++) { if ($i == "dev") d = $(i + 1); if ($i == "metric") m = $(i + 1) } print m, d }' | sort -n | head -1 | cut -d' ' -f2; }

check "today: on the wifi by NetworkManager" "$(reaches) $(names) $(way_out)" "yes 192.0.2.1 $wifi"

apt-get install -y /debs/*.deb "$v/netcfgd.deb" > "$v/install.log" 2>&1
check "install: it says that the wifi is missing, and the two commands" \
	"$(grep -c 'wifi network whose passphrase\|:     ncfg wifi add\|:     netcfgd_select.sh netcfgd' "$v/install.log")" 3
check "install: and leaves the laptop on the network meanwhile" \
	"$(reaches) $(runs NetworkManager) $(runs netcfgd)" "yes active inactive"

expect /payload/add.exp "Home Net" "wrong horse" > "$v/wrong.log" 2>&1
netcfgd_select.sh netcfgd > "$v/wrong-select.log" 2>&1
check "a wrong passphrase: the switch answers 1" "$?" 1
check "a wrong passphrase: and what ran before is back, on the network" \
	"$(reaches) $(names) $(runs NetworkManager)" "yes 192.0.2.1 active"

ncfg wifi forget "Home Net" > /dev/null 2>&1
expect /payload/add.exp "Home Net" "correct horse" > "$v/right.log" 2>&1
check "the right one: ncfg takes it" "$?" 0
netcfgd_select.sh netcfgd > "$v/right-select.log" 2>&1
check "the right one: the switch answers 0" "$?" 0
check "the right one: on the network by the wifi, by netcfgd" \
	"$(reaches) $(way_out) $(runs netcfgd) $(runs NetworkManager)" "yes $wifi active inactive"
check "the right one: names resolve" "$(names)" 192.0.2.1
waitfor 'ncfg plan 2>/dev/null | grep -qx "nothing to do"' 30
check "the right one: nothing left to do, and nothing to warn of" "$(ncfg plan 2>/dev/null)" "nothing to do"

# Daily use on the wifi, which is where the holder's laptop kept losing its
# connection (project.md 10.995): one TCP connection held to the access point's
# side, a line a second; a name every second; a scan every 15 s, as the tray
# asks; three minutes, through renewals of a 2-minute lease. Nothing may drop.
ip netns exec air sh -c 'nc -lk 192.0.2.1 9 | while read -r l; do echo "$(date +%s) $l"; done > /tmp/wheld' &
sleep 1
: > /tmp/wdns
(
	n=0
	while [ "$n" -lt 185 ]; do n=$((n + 1)); echo "line $n"; sleep 1; done |
		nc -N 192.0.2.1 9 2> /tmp/wheld.err
	echo "$?" > /tmp/wheld.rc
) &
held=$!
(
	n=0
	while [ "$n" -lt 180 ]; do
		timeout 3 getent hosts example.net > /dev/null || echo "$(date +%s)" >> /tmp/wdns
		sleep 1
		n=$((n + 1))
	done
) &
names_watch=$!
n=0
while [ "$n" -lt 12 ]; do timeout 20 ncfg wifi scan > /dev/null 2>&1; sleep 15; n=$((n + 1)); done
wait "$held" "$names_watch"
pkill -f 'nc -lk 192.0.2.1 9'
gap=$(awk 'NR > 1 && $1 - p > m { m = $1 - p } { p = $1 } END { print m + 0 }' /tmp/wheld)
check "daily use on the wifi: a held connection through scans and renewals" \
	"$(cat /tmp/wheld.rc) $([ "$(wc -l < /tmp/wheld)" -ge 175 ] && echo whole) $([ "$gap" -le 3 ] && echo steady)" \
	"0 whole steady"
check "  and names all the while" "$(wc -l < /tmp/wdns)" 0
cp /tmp/wheld /tmp/wdns "$v/" 2> /dev/null

# The DHCP client killed outright, which nothing but looking for it tells of:
# without another the laptop is off the network when the lease runs out (10.971).
pkill -9 -x dhcpcd
waitfor '[ "$(pgrep -xc dhcpcd)" -gt 1 ]' 30
sleep 5
check "a DHCP client that died is started again, and the address stays" \
	"$(pgrep -f "^dhcpcd: $wifi \\[ip4" | wc -l) $(reaches) $(way_out)" "1 yes $wifi"

# And wpa_supplicant, without which there is no wifi at all.
old=$(pgrep -xo wpa_supplicant)
pkill -9 -x wpa_supplicant
waitfor '[ -n "$(pgrep -xo wpa_supplicant)" ] && [ "$(pgrep -xo wpa_supplicant)" != "$old" ]' 60
sleep 3
check "a supplicant that died is started again, and joins" "$(reaches) $(names) $(way_out)" \
	"yes 192.0.2.1 $wifi"

# Somebody with no rights but those given them, as the guide has it: refused in
# words, let in without netcfgd starting again, and out again as soon (10.972).
# Since 10.994 the netcfgd group holds view and laptop by default, so being put
# in it is the whole of being given the right.
useradd -m -s /bin/sh ann
ann() { su - ann -c "$1" 2>&1; }
check "a user outside the netcfgd group is told so, and how to get in" \
	"$(ann 'ncfg wifi status' | grep -c 'may not look.*usermod -aG netcfgd')" 1
usermod -aG netcfgd ann
waitfor "ann 'ncfg wifi status' | grep -q COMPLETED" 20
check "put in it, they are let in, with nothing else set" "$(ann 'ncfg wifi status' | grep -c COMPLETED)" 1
check "  and see the other network too" "$(ann 'ncfg wifi scan' | grep -c ' Cafe')" 1
expect /payload/add.exp Cafe "flat black" ann > "$v/cafe.log" 2>&1
check "they add it, with a passphrase that is wrong" "$?" 0
ann 'ncfg wifi connect Cafe' > "$v/cafe-wrong.log"
check "  which is said, and the laptop stays on the network it had" \
	"$(grep -ci 'passphrase\|WRONG_KEY' "$v/cafe-wrong.log" | sed 's/^[1-9].*/said/') $(reaches)" "said yes"
expect /payload/add.exp Cafe "flat white" ann >> "$v/cafe.log" 2>&1
check "  they put it right by adding it again" "$?" 0
on() { # NETWORK GATEWAY: joined by them, with a lease and names there
	ann "ncfg wifi connect \"$1\"" > /dev/null
	waitfor "getent hosts example.net | grep -q '^$2 '" 40
	getent hosts example.net | awk '{ print $1 }'
}
client=$(pgrep -f "^dhcpcd: $wifi \\[ip4" | head -1)
check "to the cafe and home again, three times, with names at each" \
	"$(for turn in 1 2 3; do on Cafe 203.0.113.1; on 'Home Net' 192.0.2.1; done | tr '\n' ' ')" \
	"203.0.113.1 192.0.2.1 203.0.113.1 192.0.2.1 203.0.113.1 192.0.2.1 "
check "  and netcfgd takes none of it for a fight over resolv.conf" \
	"$({ if [ -f /var/log/netcfgd.log ]; then cat /var/log/netcfgd.log; else
		journalctl -b -u netcfgd; fi; } | grep -c 'taken back\|took /etc/resolv.conf back')" 0
check "  its DHCP client being the one it was" "$(pgrep -f "^dhcpcd: $wifi \\[ip4" | head -1)" "$client"

# The file a VPN's provider hands out (10.975), turned on by them: everything goes
# through it at either network, and nothing of it is left when it is off.
ncfg tunnel add /root/office.conf > "$v/vpn.log" 2>&1
check "a VPN's file is taken in, and it is off" \
	"$? $(getent hosts x.office.example | wc -l) $(grep -c 'is off' "$v/vpn.log")" "0 0 1"
vpn() { # what is asked, who answers for the VPN's names, the way out, and the plan
	waitfor "[ \"\$(ncfg plan 2>/dev/null)\" = 'nothing to do' ]" 40
	echo "$(sed -n 's/^nameserver //p' /etc/resolv.conf | tr '\n' ' ')$(getent hosts x.office.example |
		awk '{ print $1 }') $(ip route get 198.18.9.9 | grep -o 'dev [^ ]*') $(ncfg plan 2>/dev/null)"
}
ann 'ncfg tunnel up office' > /dev/null
waitfor 'getent hosts x.office.example' 30
on="10.9.0.1 10.9.0.1 dev office nothing to do"
check "  on, everything is sent through it and its nameserver asked alone" "$(vpn)" "$on"
rules=$(ncfg status --json | grep -c '"priority"')
ann 'ncfg wifi connect Cafe' > /dev/null
waitfor "ip -4 addr show $wifi | grep -q 203.0.113" 40
check "  and so at the cafe" "$(vpn)" "$on"
netcfgd_restart() { if [ -n "$systemd" ]; then systemctl restart netcfgd; else /etc/init.d/netcfgd restart; fi; }
netcfgd_restart > /dev/null 2>&1
waitfor 'ncfg status' 30
sleep 10
check "  and with netcfgd started again" "$(vpn) $(ncfg status --json | grep -c '"priority"')" "$on $rules"
ann 'ncfg tunnel down office' > /dev/null
check "  off, nothing of it is left in the way" "$(vpn)" "203.0.113.1  dev $wifi nothing to do"
ncfg tunnel remove office > /dev/null 2>&1
ncfg apply > /dev/null 2>&1
check "  and removed, its keys are gone" "$? $(ls /etc/netcfgd/secrets | grep -c office)" "0 0"
ann 'ncfg wifi connect "Home Net"' > /dev/null
check "  home again" "$(reaches)" yes

ncfg control set --view root --laptop root > /dev/null
waitfor "ann 'ncfg wifi status' | grep -q 'may not look'" 20
check "the right taken back, they are out" "$(ann 'ncfg wifi status' | grep -c 'may not look')" 1

# The cable. NetworkManager had a client on that port, and so has netcfgd.
touch "$v/cable"
waitfor "[ \"\$(way_out)\" = $cable ]" 90
check "a cable put in is the way out" "$(way_out) $(names)" "$cable 198.51.100.1"
check "  and the wifi stays up beside it" "$(reaches)" yes

netcfgd_select.sh back > "$v/back.log" 2>&1
check "back: it answers 0" "$?" 0
check "back: on both by NetworkManager" \
	"$(reaches) $(way_out) $(runs NetworkManager) $(runs netcfgd)" "yes $cable active inactive"

netcfgd_select.sh netcfgd > "$v/again.log" 2>&1
check "again: it answers 0, on the network" "$? $(reaches) $(way_out)" "0 yes $cable"
if [ -n "$systemd" ]; then journalctl -b --no-pager; else cat /var/log/netcfgd.log; fi > "$v/journal.log" 2>&1
if [ "$failed" = 0 ]; then say "VERDICT ok"; else say "VERDICT bad"; fi
exit 0
