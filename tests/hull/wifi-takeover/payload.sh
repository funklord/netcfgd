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
