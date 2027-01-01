#!/bin/sh
# What a router translates in iptables, taken over by netcfgd and given back
# (project.md 10.1066): a masquerade, port forwards and an MSS clamp, asked with
# packets and not by reading rules. Run by `make live` inside `unshare -rn`.
#
#     inside 192.168.5.2 -- lan0 [router] wan0 -- 203.0.113.2 outside
#
# WHAT STOPS IT
#   The two hosts are `sleep 300` in namespaces of their own, the daemon is
#   killed by its pid, and every wait is a counted loop.
#
# POSIX sh, not bash: this runs wherever the project does.

set -eu

PATH="$PATH:/usr/sbin:/sbin"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "translation_import.sh: FAIL: $1" >&2
		exit 1
	fi
	echo "translation_import.sh: skipping: $1"
	exit 0
}
[ -x "$build/netcfgd" ] || skip "netcfgd is not built (make -C c)"
command -v iptables-nft-restore >/dev/null 2>&1 || skip "no iptables-nft"
command -v nft >/dev/null 2>&1 || skip "no nft"
command -v nsenter >/dev/null 2>&1 || skip "no nsenter"
command -v python3 >/dev/null 2>&1 || skip "no python3"
ip link set lo up 2>/dev/null || skip "no namespace to run in (unshare -rn)"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-nat-import.XXXXXX")
pids=
daemon=
cleanup() {
	for pid in $daemon $pids; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc/conf.d" "$work/run" "$work/home"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_STATE_DIR="$work/state"
export NCFG_SLOT_DIR="$work/slot" NCFG_RESOLV_CONF="$work/resolv.conf" HOME="$work/home"
ncfg="$build/ncfg"

failures=0
check() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "       expected: $3"
		echo "       actual:   $2"
		failures=$((failures + 1))
	fi
}
until_true() { # $1 a condition, $2 tenths of a second at most
	tries=0
	while ! eval "$1" >/dev/null 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt "$2" ] || return 0
		sleep 0.1
	done
}

unshare --net -- sleep 300 &
inside=$!
unshare --net -- sleep 300 &
outside=$!
pids="$inside $outside"
sleep 0.5
ip link add lan0 type veth peer name eth0 netns "$inside"
ip link add wan0 type veth peer name eth0 netns "$outside"
on() { # $1 a pid, the rest a command in its namespace
	at=$1
	shift
	nsenter -t "$at" -n "$@"
}
on "$inside" ip link set lo up
on "$inside" ip addr add 192.168.5.2/24 dev eth0
on "$inside" ip link set eth0 up
on "$inside" ip route add default via 192.168.5.1
on "$outside" ip link set lo up
on "$outside" ip addr add 203.0.113.2/24 dev eth0
on "$outside" ip link set eth0 up

cat > "$work/etc/netcfgd.conf" <<'CONF'
device "lan0" { kind = "physical" }
device "wan0" { kind = "physical" }
interface "lan0" { config = ["192.168.5.1/24"]; forwarding = true }
interface "wan0" { config = ["203.0.113.1/24"]; forwarding = true }
CONF

# Answers one line: the address it was asked from.
serve() { # $1 a pid, $2 a port
	# `exec`, so that the pid kept is the server's and not a shell's around it.
	(exec nsenter -t "$1" -n python3 -I -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1]))); s.listen(20); s.settimeout(280)
while True:
    c, who = s.accept()
    c.sendall(who[0].encode()); c.close()
' "$2") &
	pids="$pids $!"
}
serve "$outside" 80
serve "$inside" 80
serve "$inside" 22
serve "$inside" 6001
ask() { # $1 a pid, $2 an address, $3 a port: who the far end saw, or "none"
	on "$1" python3 -I -c '
import socket, sys
s = socket.socket(); s.settimeout(1.5)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); print(s.recv(64).decode() or "none")
except OSError:
    print("none")
' "$2" "$3"
}
# What the outside and the inside see of each other, on one line.
seen() {
	echo "$(ask "$inside" 203.0.113.2 80) $(ask "$outside" 203.0.113.1 8080)" \
		"$(ask "$outside" 203.0.113.1 2222) $(ask "$outside" 203.0.113.1 6001)" \
		"$(ask "$outside" 203.0.113.1 6005)"
}
translates() { iptables-nft-save -t nat 2>/dev/null | grep -c -- '^-A' || true; }

cat > "$work/rules" <<'RULES'
*mangle
:FORWARD ACCEPT [0:0]
-A FORWARD -o wan0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -i wan0 -p tcp -m tcp --dport 8080 -m comment --comment "the web server" -j DNAT --to-destination 192.168.5.2:80
-A PREROUTING -d 203.0.113.1/32 -p tcp -m tcp --dport 2222 -s 203.0.113.0/24 -j DNAT --to-destination 192.168.5.2:22
-A PREROUTING -i wan0 -p tcp -m tcp --dport 6000:6003 -j DNAT --to-destination 192.168.5.2
-A POSTROUTING -s 192.168.5.0/24 -o wan0 -j MASQUERADE
COMMIT
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -i lan0 -j ACCEPT
-A FORWARD -i wan0 -p tcp -m multiport --dports 80,22,6000:6003 -j ACCEPT
COMMIT
RULES
iptables-nft-restore < "$work/rules"
"$build/netcfgd" --config-dir "$work/etc" --run-dir "$work/run" --factory-dir "$work/factory" \
	> "$work/log" 2>&1 &
daemon=$!
until_true '[ -s "$work/state/standing.json" ] && "$ncfg" status' 200
until_true '[ "$(ask "$outside" 203.0.113.1 8080)" != none ]' 100
expected="203.0.113.1 203.0.113.2 203.0.113.2 203.0.113.2 none"
check "iptables translates, as it was written to" "$(seen)" "$expected"

check "the firewall goes first, and says the translation can follow" \
	"$("$ncfg" firewall import 2>&1 | grep -c 'which can follow: ask again')" "3"
"$ncfg" firewall import take > "$work/said" 2>&1 || cat "$work/said"
until_true '[ -f "$work/etc/conf.d/firewall.conf" ]' 100
until_true '"$ncfg" confirm' 100
check "netcfgd's firewall in force, iptables' translation still works" "$(seen)" "$expected"

until_true '"$ncfg" firewall import | grep -q "^translation"' 100
shown=$("$ncfg" firewall import 2>&1) || true
printf '%s\n' "$shown" > "$work/shown"
check "asked again, it shows what iptables translates" \
	"$(grep -cE '^	(nat = "ipv4"|clamp_mss = true|port_forward "(the-web-server-8080|tcp-2222|tcp-6000-6003)" \{)$' "$work/shown")" "5"
check "  and nothing it could not say" "$(grep -c 'stays with iptables' "$work/shown" || true)" "0"

before=$(iptables-nft-save -t nat | grep '^-A')
"$ncfg" firewall import take --confirm-within 12 > "$work/said" 2>&1 || cat "$work/said"
until_true '[ "$(translates)" = 0 ]' 100
check "switched, iptables translates nothing" "$(translates)" "0"
check "  and every packet goes as before" "$(seen)" "$expected"
check "  the interface has its address yet" "$(ip -br addr show wan0 | grep -c 203.0.113.1/24)" "1"
check "  the clamp is netcfgd's" "$(nft list table inet netcfgd | grep -c 'oifname "wan0".*maxseg size set rt mtu')" "1"
check "  and nothing is left to do" "$("$ncfg" plan 2>&1)" "nothing to do"
until_true '[ "$(translates)" = 4 ]' 300
check "not confirmed, iptables' rules are back as they were" \
	"$(iptables-nft-save -t nat | grep '^-A')" "$before"
check "  and translate" "$(seen)" "$expected"

"$ncfg" firewall import take > "$work/said" 2>&1 || cat "$work/said"
until_true '[ "$(translates)" = 0 ]' 100
"$ncfg" confirm > /dev/null 2>&1 || true
check "confirmed, it stands" "$(seen) $(ls "$work/etc/conf.d" | tr '\n' ' ')" \
	"$expected firewall.conf translation.conf "
check "  and there is nothing more to take over" \
	"$("$ncfg" firewall import 2>&1 | grep -c 'nothing here filters or translates')" "1"
iptables-nft-restore < "$work/rules"
until_true '[ "$(translates)" = 0 ]' 100
check "a boot script that loads it again does not bring it back" "$(translates) $(seen)" "0 $expected"
"$ncfg" config rm translation > "$work/said" 2>&1 || cat "$work/said"
until_true '[ "$(translates)" = 4 ]' 100
check "the file deleted, iptables translates again" "$(translates) $(seen)" "4 $expected"

# What cannot be said the same keeps its chain, and takes nothing with it.
iptables-nft -t nat -I POSTROUTING -d 10.0.0.0/8 -o wan0 -j ACCEPT
until_true '"$ncfg" firewall import | grep -q "nothing like .ACCEPT"' 100
shown=$("$ncfg" firewall import 2>&1) || true
check "a chain with an exception stays whole, and the rule is named" \
	"$(printf '%s\n' "$shown" | grep -c 'POSTROUTING chain stays with iptables.*-d 10.0.0.0/8') $(printf '%s\n' "$shown" | grep -c 'nat = ' || true)" "1 0"
check "  the other chain goes" "$(printf '%s\n' "$shown" | grep -c 'port_forward "')" "3"
iptables-nft -t nat -D POSTROUTING -d 10.0.0.0/8 -o wan0 -j ACCEPT

if [ "$failures" -ne 0 ]; then
	sed 's/^/log: /' "$work/log" | grep -v fuzznetd | tail -60
	sed 's/^/shown: /' "$work/shown"
	echo "translation_import.sh: $failures check(s) failed"
	exit 1
fi
echo "translation_import.sh: all checks passed"
