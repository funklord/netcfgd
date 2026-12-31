#!/bin/sh
# The internet shared over wifi by one command, as a phone and as a guest meets
# it (project.md 10.1163).
#
# One vm. `wan0` is a wire to a namespace, `home`, that is a home's router: the
# internet is an address behind it (203.0.113.10), and the LAN's printer an
# address on the wire's own network (10.9.0.50), which is where a home's LAN is
# from a machine on it. `home` has no route to anything this machine hands out,
# so an answer comes back only to what was translated. wlan0 is a radio
# `ncfg wifi activate` took on as a client and nobody joined, a laptop's on its
# cable; wlan1's phy is in the namespace `phone`. Asserted:
#
#   - shared with a window: the phone joins by the password, is leased an address
#     and reaches the internet and the LAN, translated;
#   - `ncfg revert`: every file is as it was, and the access point is gone;
#   - shared for guests and kept: the phone reaches the internet, and neither the
#     printer nor this machine, which the household's phone does;
#   - and a plan afterwards has nothing to do.
#
# Where sharing is refused is share_test's, and who may ask authorize_test's.
#
# Always exits 0 and reports through /verdict/share.
#
# HOW IT STOPS: every wait is bounded (a wait is `until_` with a limit in tenths
# of a second, dhcpcd 20 s, a ping 3 s), the steps are a fixed list, and the vm
# takes every process with it.
set -u
PATH=/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/bin
export PATH
out=/verdict/share
: > "$out"
failed=0
say() { echo "$*" >> "$out"; echo "share: $*"; }
check() { # $1 what, the rest a command
	what=$1
	shift
	if "$@" >/dev/null 2>&1; then
		say "ok   $what"
	else
		say "FAILED $what"
		failed=1
	fi
}
until_() { # $1 tenths of a second, the rest a command
	limit=$1
	shift
	n=0
	until "$@" >/dev/null 2>&1; do
		[ "$n" -ge "$limit" ] && return 1
		sleep 0.1
		n=$((n + 1))
	done
}
mount -t tmpfs -o size=64m tmpfs /tmp 2>/dev/null
work=/tmp/share
mkdir -p "$work/etc/conf.d" "$work/run" "$work/sta"
build=/repo/c
for program in "$build/netcfgd" "$build/ncfg" hostapd dnsmasq wpa_supplicant dhcpcd nft; do
	command -v "$program" >/dev/null || { say "VERDICT bad: there is no $program"; exit 0; }
done

modprobe mac80211_hwsim radios=2
until_ 50 test -e /sys/class/net/wlan1 || { say "VERDICT bad: hwsim gave no second radio"; exit 0; }
ip netns add phone
iw phy "$(cat /sys/class/net/wlan1/phy80211/name)" set netns name phone
ip -n phone link set lo up
ip netns add home
# hull's own wire to the vm is a second way out, which this rig is not about.
ip link set eth0 down 2>/dev/null
ip link add wan0 type veth peer name up0 netns home
ip -n home link set lo up
ip -n home addr add 203.0.113.10/32 dev lo
ip -n home addr add 10.9.0.1/24 dev up0
ip -n home addr add 10.9.0.50/24 dev up0
ip -n home link set up0 up

# Drop-ins, as a client keeps them: a block in netcfgd.conf is a hand's.
cat > "$work/etc/conf.d/interface-wan0.conf" <<'CONF'
# The wire to the router.
interface wan0 {
	config = "10.9.0.2/24"
	routes = "default via 10.9.0.1"
}
CONF
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
"$build/netcfgd" > "$work/daemon.log" 2>&1 &
until_ 100 test -e "$work/run/fuzznet.sock" || say "  the daemon's socket never appeared"
ncfg() { timeout 60 "$build/ncfg" "$@"; }
up() { ip netns exec home ping -c 1 -W 1 10.9.0.2; }
until_ 100 up || say "  the wire to the router never came up"
ncfg wifi activate wlan0 > "$work/activate.log" 2>&1
say "ncfg wifi activate wlan0 rc=$?"
cp -r "$work/etc/conf.d" "$work/before"

S() { ip netns exec phone wpa_cli -p "$work/sta" -i wlan1 "$@" 2>/dev/null; }
joined() { S status | grep -q '^wpa_state=COMPLETED'; }
P() { ip netns exec phone "$@"; }
reaches() { P ping -c 3 -W 1 -i 0.3 "$1"; }
unreached() { ! reaches "$1"; }
join() { # $1 the network's name, $2 its password
	printf 'ctrl_interface=%s\nnetwork={\n\tssid="%s"\n\tpsk="%s"\n}\n' "$work/sta" "$1" "$2" \
		> "$work/sta.conf"
	P wpa_supplicant -B -i wlan1 -c "$work/sta.conf" -f "$work/sta.log" -P "$work/sta.pid" \
		>/dev/null 2>&1
	: > "$work/given"
	until_ 400 joined && P timeout 20 dhcpcd -1 -4 -t 15 -h phone --script /payload/hook.sh wlan1 \
		> "$work/client.log" 2>&1
	say "  the phone is given: $(cat "$work/given")"
	router=$(sed -n 's/.* routers=\([0-9.]*\) .*/\1/p' "$work/given" | tail -1)
	P ip route replace default via "${router:-192.0.2.1}" 2>/dev/null
}
leave() {
	kill "$(cat "$work/sta.pid")" 2>/dev/null
	P pkill dhcpcd 2>/dev/null
	P ip addr flush dev wlan1
	sleep 1
}
has_ap() { iw dev wlan0 info | grep -q 'type AP'; }
no_ap() { ! has_ap; }

say "-- shared, with a window"
printf 'correct horse' | ncfg wifi share "Our house" --confirm-within 100 > "$work/share.log" 2>&1
check "ncfg wifi share takes it" test "$?" = 0
sed 's/^/  | /' "$work/share.log" >> "$out"
until_ 200 has_ap
join "Our house" "correct horse"
check "a phone joins it by the password" joined
check "  and is leased an address, clear of the wire's" grep -q 'address=192\.168\.' "$work/given"
check "  and reaches the internet, translated" reaches 203.0.113.10
check "  and the LAN, not being a guest" reaches 10.9.0.50
check "  and this machine" reaches "$router"
leave
ncfg revert > "$work/revert.log" 2>&1
say "ncfg revert rc=$?"
until_ 200 no_ap
check "taken back, there is no access point" no_ap
check "  and every file is as it was" diff -r "$work/before" "$work/etc/conf.d"

say "-- shared with guests, and kept"
printf 'guest-pass-1' | ncfg wifi share "Our guests" --guests --confirm-within 100 \
	> "$work/share-guests.log" 2>&1
check "ncfg wifi share --guests takes it" test "$?" = 0
until_ 200 has_ap
ncfg confirm > "$work/confirm.log" 2>&1
check "ncfg confirm keeps it" test "$?" = 0
join "Our guests" "guest-pass-1"
check "a guest joins" joined
check "  and reaches the internet" reaches 203.0.113.10
check "  and not the printer on the network this machine is on" unreached 10.9.0.50
check "  nor the router, by its address there" unreached 10.9.0.1
check "  nor this machine, beyond the address and the names it gives" unreached "$router"
check "hostapd keeps the guests apart" grep -q '^ap_isolate=1$' "$work/run/hostapd/wlan0.conf"
ncfg plan > "$work/plan.log" 2>&1
check "a plan afterwards has nothing to do" grep -q '^nothing to do' "$work/plan.log"

if [ "$failed" -ne 0 ]; then
	for log in activate share revert share-guests confirm plan client; do
		sed "s/^/  $log: /" "$work/$log.log" 2>/dev/null | tail -12 >> "$out"
	done
	diff -r "$work/before" "$work/etc/conf.d" 2>&1 | head -60 | sed 's/^/  files: /' >> "$out"
	nft list table inet netcfgd 2>&1 | head -90 | sed 's/^/  nft: /' >> "$out"
	grep -v "devlink could not" "$work/daemon.log" | tail -60 | sed 's/^/  daemon: /' >> "$out"
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
