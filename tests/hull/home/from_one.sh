#!/bin/bash
# The three boxes configured from one of them (project.md 10.968, decision
# 0343): somebody with no rights on the desktop joins the estate and changes the
# NAS and the backup box from there, by `ncfg --at` and by the window, each also
# done wrong. Run by run.sh on the boxes its cold start left.
#
#     from_one.sh HULL
#
# HOW IT STOPS: every step is under a timeout, and nothing loops without a count.
set -u
hull=$1
v=tests/hull/home/verdict
failed=0
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then echo "home: from one: ok   $1"; else
		echo "home: from one: FAIL $1 -- expected '$3', got '$2'"
		failed=1
	fi
}
on() { # BOX COMMAND, as root there; its stderr with its stdout
	timeout "${T:-60}" "$hull" exec "$1" -- sh -c "export PATH=/usr/sbin:/sbin:/usr/bin:/bin; ${*:2}" \
		2> >(grep -v 'running core is another build' >&2)
}
ann() { T=${T:-100} on ml350 "su - ann -c '{ $*; } 2>&1'"; }
waits() { # SECONDS, then a command of this script: whether it came true
	local until=$((SECONDS + $1))
	shift
	while [ "$SECONDS" -lt "$until" ]; do
		"$@" > /dev/null 2>&1 && { echo yes; return; }
		sleep 2
	done
	echo no
}
put() { # HOST NAME LINES: what ncfg said, and its status
	ann "printf \"$3\" | ncfg config put $2 --replace --at $1; echo rc \$?"
}
address() { on "$1" "ip -4 -o addr show $2" | awk '{ print $4 }' | tr '\n' ' '; }
has() { [ "$(address "$1" "$2")" = "$3 " ]; }
answers() { ann "timeout 12 ncfg status --at $1" | grep -q '^node '; }
file() { on "$1" "cat /etc/netcfgd/conf.d/$2.conf"; }
said() { echo "$1" | grep -c "$2"; }

# ---- One estate, as doc/first-run.md has it.
for box in nas backup ml350; do
	# The image's own name is what init gave all three back.
	on "$box" "hostname $box"
	on "$box" 'ncfg pair open > /dev/null; iptables -I INPUT -p udp --dport 48090 -j ACCEPT'
done
code() {
	on nas '(timeout 60 ncfg pair > /tmp/code 2>&1 < /dev/null &); sleep 4'
	on nas 'grep -o "FZI1:[A-Z0-9]*" /tmp/code | head -1'
}
sleep 3
for box in backup ml350; do
	new=$(code)
	check "$box joins the estate" "$(T=130 on "$box" "ncfg pair join $new" | grep -c '^joined')" 1
	sleep 2
done
on ml350 'useradd -m -s /bin/sh ann'
new=$(code)
check "a user on the desktop joins it" "$(ann "timeout 60 ncfg join $new > /dev/null; echo \$?")" 0
on ml350 "su - ann -c '(timeout 3000 ncfg host > /dev/null 2>&1 < /dev/null &)'"
for box in nas backup ml350; do
	check "they reach $box by its name" "$(waits 240 answers "$box")" yes
done
check "a second estate is refused before its code is spent" \
	"$(said "$(ann 'ncfg join FZI1:ANYTHING; echo rc $?')" 'in an estate already\|^rc 1')" 2

# ---- Looking first.
check "the backup box's plan, from the desktop" "$(ann 'ncfg plan --at backup' | head -1)" "nothing to do"
check "a file of the NAS's, from the desktop" "$(ann 'ncfg config get interface-eth0 --at nas')" \
	"$(file nas interface-eth0)"

# ---- Interfaces.
check "an address for a spare port of the NAS's: kept" \
	"$(said "$(put nas interface-eth1 'interface eth1 {\n\tconfig = \"172.16.1.1/24\"\n}\n')" '^rc 0')" 1
check "  and there" "$(address nas eth1)" "172.16.1.1/24 "
put nas interface-eth1 'interface eth1 {\n\tconfig = \"172.16.1.2/24\"\n}\n' > /dev/null
check "another in the same subnet is there at once" "$(address nas eth1)" "172.16.1.2/24 "
check "the storage net, on the NAS and the backup box" "$(
	put nas interface-br-storage 'interface br-storage {\n\tconfig = [\"10.1.0.1/24\", \"10.1.0.11/24\"]\n}\n' | grep -c '^rc 0'
	put backup interface-br-storage 'interface br-storage {\n\tconfig = [\"10.1.0.3/24\", \"10.1.0.13/24\"]\n}\n' | grep -c '^rc 0')" \
	"$(printf '1\n1')"
check "  full frames between them by the new addresses" \
	"$(on backup 'ping -c1 -W2 -M do -s 8972 -I 10.1.0.13 10.1.0.11 | grep -c " 0% packet loss"')" 1
check "  and the desktop has the NAS's files still" "$(on ml350 'timeout 20 cat /mnt/nas/file')" hello

# ---- Firewalls: what iptables does today, in netcfgd's words and then alone.
ports() { on router "sh /payload/ports.sh $1 21 22 80 111 443 631 635 2049 4045 5432 8080 8443 27117"; }
nas_today=$(ports 10.0.0.11)
backup_today=$(ports 10.0.0.15)
sed '/accept "estate"/,/^\t\t}/d' tests/hull/home/firewall/nas.conf > "$v/shut.conf"
out=$(ann 'ncfg config put firewall --at nas < /verdict/shut.conf; echo rc $?')
check "a firewall that shuts the estate out is refused" "$(said "$out" '^rc 1\|would shut out the host')" 2
check "  and not left behind" "$(on nas 'ls /etc/netcfgd/conf.d | grep -c firewall')" 0
for box in nas backup; do
	check "$box's own is taken" \
		"$(ann "ncfg config put firewall --at $box < /payload/firewall/$box.conf; echo rc \$?" | tail -1)" "rc 0"
	on "$box" 'netfilter-persistent flush; iptables -P INPUT ACCEPT' > /dev/null 2>&1
done
check "the NAS lets in what it did" "$(ports 10.0.0.11)" "$nas_today"
check "the backup box lets in what it did" "$(ports 10.0.0.15)" "$backup_today"

# ---- Cut off by the change, by one and by all.
# A link an operator of the estate came in by keeps its address since 10.1042, once
# the daemon has written down who did, within 30 s: so a cut went through or not by
# how fast this ran. Switched off, as what is looked at here is the undo.
for box in nas backup; do
	check "the operator's link to $box is not kept for them" \
		"$(said "$(put $box 50-in-use 'global {\n\tin_use {\n\t\testate = false\n\t}\n}\n')" '^rc 0')" 1
done
old=$(file nas interface-eth0)
bad='interface eth0 {\n\tconfig = \"10.77.0.1/16\"\n}\n'
out=$(put nas interface-eth0 "$bad")
check "a change that cuts the NAS off is said not to stand" "$(said "$out" '^rc 1\|puts back')" 2
check "  it takes it back by itself" "$(waits 60 has nas eth0 10.0.0.11/16)" yes
check "  its file too" "$(file nas interface-eth0)" "$old"
check "  and is reached again" "$(waits 120 answers nas)" yes
check "  the changes before it stand" "$(address nas eth1)" "172.16.1.2/24 "
out=$(T=118 put estate interface-eth1 'interface eth1 {\n\tconfig = \"172.16.2.2/24\"\n}\n')
check "one change for all of them: kept by both servers" "$(address nas eth1)$(address backup eth1)" \
	"172.16.2.2/24 172.16.2.2/24 "

# ---- netcfgd killed while it waits.
(put backup interface-eth0 "$bad" > "$v/killed.log" 2>&1) &
check "the backup box, cut off" "$(waits 20 has backup eth0 10.77.0.1/16)" yes
on backup 'pkill -9 -x netcfgd; sleep 1; /etc/init.d/netcfgd restart' > /dev/null 2>&1
check "  and its netcfgd killed: it starts with what it had" "$(waits 40 has backup eth0 10.0.0.15/16)" yes
wait $!
check "  and the desktop is not told that it was kept" "$(grep -c '^rc 1' "$v/killed.log")" 1

# ---- A later build installed over it: nothing it runs may notice.
# The last one sent may have its answer on the way as ping is stopped, which ping counts as lost.
lost='/icmp_seq=/ { split($0, part, "icmp_seq="); now = part[2] + 0; if (now != last + 1) gap = 1; last = now }
/ transmitted/ { sent = $1 } END { print (last && !gap && sent - last <= 1) ? "none" : "some" }'
for box in nas backup ml350; do
	case $box in nas) at=10.0.0.11 ;; backup) at=10.0.0.15 ;; ml350) at=10.0.0.3 ;; esac
	state='echo $(pgrep -x dhcpcd | sort -n) $(ip -4 -o addr show scope global | awk "{ print \$2, \$4 }" | sort) $(ip -4 route show default)'
	was=$(on "$box" "$state")
	ran=$(on "$box" 'pgrep -xo netcfgd')
	# The postinst keeps down what this release keeps down (10.1033): its
	# policy file, taken away here, is back as apt returns -- before the new
	# daemon's first check, a minute after it starts.
	on "$box" 'rm -f /usr/sbin/policy-rc.d'
	on router "(ping -i 0.2 -w 60 $at > /tmp/upgrade-$box 2>&1 < /dev/null &); sleep 1"
	T=100 on "$box" 'apt-get install -y /verdict/netcfgd-next.deb' > "$v/upgrade-$box.log" 2>&1
	check "  its postinst keeps packages from starting what it replaced" \
		"$(on "$box" 'sed -n 2p /usr/sbin/policy-rc.d 2>/dev/null | grep -c "^# netcfgd:"')" 1
	check "$box is upgraded" "$(on "$box" "dpkg-query -W -f '\${Version}' netcfgd")" "$(cut -d- -f1 VERSION)-999"
	check "  the new netcfgd runs, and one of it" \
		"$(waits 30 eval '[ "$(on $box "pgrep -xc netcfgd")" = 1 ] && [ "$(on $box "pgrep -xo netcfgd")" != "$ran" ]')" yes
	check "  with nothing to do" "$(waits 30 eval 'on $box "ncfg plan" | grep -qx "nothing to do"')" yes
	check "  the same DHCP clients, addresses and route" "$(on "$box" "$state")" "$was"
	sleep 5
	on router 'pkill -INT -x ping; sleep 1'
	check "  no ping lost" "$(on router "cat /tmp/upgrade-$box" | awk "$lost")" none
done
check "  the desktop's NAS is there throughout" "$(on ml350 'timeout 20 cat /mnt/nas/file')" hello
for box in nas backup ml350; do
	check "  and the desktop reaches $box again" "$(waits 150 answers "$box")" yes
done

# ---- The window, as the same user.
if [ ! -x gui/build/netcfgd-gui ]; then
	echo "home: from one: the window was NOT tried: \`make gui\` builds it"
	exit "$failed"
fi
cp gui/build/netcfgd-gui "$v/netcfgd-gui"
shot() { on ml350 "DISPLAY=:77 import -window root /verdict/window-$1.png"; }
point() { on ml350 "DISPLAY=:77 xdotool $*"; }
key=$(ann 'ncfg status --at nas' | awk '$1 == "node" { print $2 }')
on ml350 "install -m755 /verdict/netcfgd-gui /usr/local/bin/netcfgd-gui
	setsid nohup Xvfb :77 -ac -screen 0 1280x900x24 > /dev/null 2>&1 < /dev/null &
	sleep 2; DISPLAY=:77 setsid nohup openbox > /dev/null 2>&1 < /dev/null &
	sleep 2; (setsid nohup su - ann -c \"DISPLAY=:77 timeout 900 /usr/local/bin/netcfgd-gui --at $key\" \
		> /verdict/window.log 2>&1 < /dev/null &)"
titled() { point "search --onlyvisible --name '$1'"; }
check "the window opens on the NAS and says so" "$(waits 60 titled 'netcfgd: nas')" yes
sleep 3
# In a window's own coordinates, as where it opens on the screen varies by its
# frame and its status line. WINDOW X Y [XDOTOOL...]
click() { point "search --onlyvisible --name '$1' mousemove --window %1 $2 $3 click ${*:4} 1 sleep 1"; }
# A dialog's Save, found from its bottom right corner rather than at a fixed
# point: Save then Cancel close to that corner, whatever the dialog's height.
# At 976,584 since 10.1067, it was below a dialog qtkit_form_area made taller
# (10.1121), and the address was typed and never saved. WINDOW
save() {
	local geometry width height
	geometry=$(point "search --onlyvisible --name '$1' getwindowgeometry --shell %1")
	width=$(echo "$geometry" | sed -n 's/^WIDTH=//p')
	height=$(echo "$geometry" | sed -n 's/^HEIGHT=//p')
	if [ -z "$width" ] || [ -z "$height" ]; then
		echo "home: from one: no geometry for the window '$1', so Save was not clicked"
		return 1
	fi
	click "$1" $((width - 129)) $((height - 21))
}
# A row of the links table opened, the old address out and a new one in.
configure() { # ROW-Y ADDRESS
	local dialog='^interface: eth. -- on nas'
	click '^netcfgd: nas' 100 "$1" --repeat 2 --delay 80
	check "  the dialog says which machine's" "$(waits 20 titled "$dialog")" yes
	sleep 2
	# The dialog as it lays out since the compact window (10.1067): the row
	# under the address list at 133, Save at the right.
	click "$dialog" 245 17
	click "$dialog" 875 133
	click "$dialog" 238 133
	point "type --delay 60 'a fixed'"
	point "key Return"
	sleep 1
	click "$dialog" 443 133
	point "type '$2'"
	click "$dialog" 790 133
	shot "dialog-$1"
	save "$dialog"
}
configure 190 172.16.4.4/24
check "an address given to the NAS in the window" "$(waits 20 has nas eth1 172.16.4.4/24)" yes
sleep 65
check "  stands when the minute is over" "$(address nas eth1)" "172.16.4.4/24 "
shot after
configure 172 10.77.0.1/16
check "one that cuts the NAS off" "$(waits 20 has nas eth0 10.77.0.1/16)" yes
check "  is waited for in a window that stays alive" "$(waits 20 titled 'Waiting for the other host')" yes
shot waiting
check "  and is taken back" "$(waits 90 has nas eth0 10.0.0.11/16)" yes
shot undone
# What the NAS itself says of it, where something here was not as it should be.
if [ "$failed" != 0 ]; then
	on nas 'ip -4 addr show eth0; cat /etc/netcfgd/conf.d/interface-eth0.conf; ncfg plan; ncfg status
		pgrep -a dhcpcd; tail -80 /var/log/netcfgd.log' > "$v/nas-failed.log" 2>&1
	echo "home: from one: the NAS's own account is in $v/nas-failed.log"
fi
exit "$failed"
