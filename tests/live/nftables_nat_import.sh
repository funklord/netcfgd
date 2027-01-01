#!/bin/sh
# What a router's own nftables.conf translates, taken over by netcfgd.
#
#     unshare -rn sh tests/live/nftables_nat_import.sh
#
# project.md 10.1070. The two ways people write one: a table that filters and
# translates, which goes whole, so its translation is netcfgd's beside it first and
# its firewall takes it out; and a `table ip nat` apart, which follows the filter.
# A host inside and one outside see the same at every step.
#
# HOW IT STOPS: each wait is counted, every process is killed by pid in the trap,
# and the rules go with the namespaces.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "nftables_nat_import.sh: FAIL: $1" >&2
		exit 1
	fi
	echo "nftables_nat_import.sh: skipping: $1"
	exit 0
}
[ -x "$build/netcfgd" ] || skip "netcfgd is not built (make -C c)"
command -v nft >/dev/null 2>&1 || skip "no nft"
command -v nsenter >/dev/null 2>&1 || skip "no nsenter"
command -v python3 >/dev/null 2>&1 || skip "no python3"
ip link set lo up 2>/dev/null || skip "no namespace to run in (unshare -rn)"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-nft-nat.XXXXXX")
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
		"$(ask "$outside" 203.0.113.1 6005)" "$(ask "$outside" 203.0.113.1 81)"
}

start() {
	"$build/netcfgd" --config-dir "$work/etc" --run-dir "$work/run" --factory-dir "$work/factory" \
		>> "$work/log" 2>&1 &
	daemon=$!
	until_true '[ -s "$work/state/standing.json" ] && "$ncfg" status' 200
}
shows() { # $1 what it begins with: 1 where the import is that now
	until_true '"$ncfg" firewall import 2>/dev/null | grep -q "^'"$1"'"' 100
	"$ncfg" firewall import > "$work/shown" 2>&1 || true
	grep -c "^$1" "$work/shown" || true
}
take() { # and kept
	"$ncfg" firewall import take > "$work/said" 2>&1 || cat "$work/said"
	until_true "$1" 100
	"$ncfg" confirm > /dev/null 2>&1 || true
}
tables() { nft list tables | sort | tr '\n' ' '; }

cat > "$work/one" <<'RULES'
table inet fw {
	set shut { type inet_service; elements = { 25 }; }
	chain input {
		type filter hook input priority 0; policy drop;
		ct state established,related accept
		iifname { "lo", "lan0" } accept
		tcp dport @shut drop
		icmp type echo-request accept
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
		iifname "lan0" oifname "wan0" accept
		ct status dnat accept
	}
	chain prerouting {
		type nat hook prerouting priority dstnat;
		iifname "wan0" jump forwards
	}
	chain forwards {
		tcp dport { 8080, 81 } dnat ip to 192.168.5.2:80 comment "the web server"
		ip saddr 203.0.113.0/24 tcp dport 2222 dnat ip to 192.168.5.2:22
		tcp dport 6000-6003 counter dnat ip to 192.168.5.2
	}
	chain postrouting {
		type nat hook postrouting priority srcnat;
		ip saddr 192.168.5.0/24 oifname "wan0" masquerade
	}
}
RULES
nft -f "$work/one"
start
until_true '[ "$(ask "$outside" 203.0.113.1 8080)" != none ]' 100
expected="203.0.113.1 203.0.113.2 203.0.113.2 203.0.113.2 none 203.0.113.2"
check "a table that filters and translates does as it was written to" "$(seen)" "$expected"
check "its translation is shown first, the whole of it" "$(shows 'translation "wan0"')" "1"
check "  with a forward for each port, by its comment where it has one" \
	"$(grep -cE '^	(nat = "ipv4"|port_forward "(the-web-server-8080|the-web-server-81|tcp-2222|tcp-6000-6003)" \{)$' "$work/shown")" "5"
check "  takes nothing out, and says what follows" \
	"$(grep -c replaces "$work/shown" || true) $(grep -c 'filters as well, which follows' "$work/shown")" "0 1"
take '[ -f "$work/etc/conf.d/translation.conf" ] && nft list table inet netcfgd | grep -q masquerade'
check "kept beside the table, every packet goes as before" "$(tables)$(seen)" \
	"table inet fw table inet netcfgd $expected"
check "its firewall follows, and takes the table out" \
	"$(shows 'firewall {') $(grep -c 'replaces = \["nftables:inet/fw"\]' "$work/shown")" "1 1"
before=$(nft list table inet fw)
"$ncfg" firewall import take --confirm-within 10 > "$work/said" 2>&1 || cat "$work/said"
until_true '! nft list table inet fw' 100
check "switched, netcfgd has both alone" "$(tables)$(seen)" "table inet netcfgd $expected"
until_true 'nft list table inet fw' 300
check "not confirmed, the table is back as it was" \
	"$(nft list table inet fw | sed 's/counter packets.*bytes [0-9]*/counter/')" \
	"$(printf '%s\n' "$before" | sed 's/counter packets.*bytes [0-9]*/counter/')"
check "  and every packet goes as before" "$(seen)" "$expected"
[ "$(shows 'firewall {')" = 1 ] || true
take '! nft list table inet fw'
check "confirmed, it stands" "$(tables)$(seen)" "table inet netcfgd $expected"
until_true '[ "$("$ncfg" plan 2>&1)" = "nothing to do" ]' 100
check "  with nothing left to do, and nothing more to take over" \
	"$("$ncfg" plan 2>&1) $("$ncfg" firewall import 2>&1 | grep -c 'nothing here filters or translates')" "nothing to do 1"

# One rule that cannot be said keeps the whole table, and is named.
"$ncfg" config rm firewall > /dev/null 2>&1
"$ncfg" config rm translation > /dev/null 2>&1
until_true 'nft list table inet fw && ! nft list table inet netcfgd' 200
nft add rule inet fw forwards meta mark 7 tcp dport 90 dnat ip to 192.168.5.2
until_true '"$ncfg" firewall import | grep -q "meta mark"' 100
"$ncfg" firewall import > "$work/shown" 2>&1 || true
check "a forward by a mark keeps the table where it is, and is named" \
	"$(grep -c 'is not converted: it also translates.*dport 90' "$work/shown") $(grep -cE '^(firewall|translation)' "$work/shown" || true)" "1 0"

# The other way: the translation in a table of its own.
nft flush ruleset
sed '/chain prerouting/,$d' "$work/one" > "$work/two"
cat >> "$work/two" <<'RULES'
}
table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "wan0" tcp dport { 8080, 81 } dnat to 192.168.5.2:80
		iifname "wan0" tcp dport 2222 dnat to 192.168.5.2:22
		iifname "wan0" tcp dport 6000-6003 dnat to 192.168.5.2
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "wan0" snat to 203.0.113.1
	}
}
RULES
nft -f "$work/two"
check "a table of each does the same" "$(seen)" "$expected"
check "the firewall is shown, with the table it takes out" \
	"$(shows 'firewall {') $(grep -c 'replaces = \["nftables:inet/fw"\]' "$work/shown")" "1 1"
take '! nft list table inet fw'
check "kept, the other table translates on" "$(tables)$(seen)" \
	"table inet netcfgd table ip nat $expected"
check "what it translates follows, in its place" \
	"$(shows 'translation "wan0"') $(grep -c 'replaces = \["nftables:ip/nat"\]' "$work/shown") $(grep -c 'nat_address = "203.0.113.1"' "$work/shown")" "1 1 1"
take '! nft list table ip nat'
check "switched, netcfgd has both alone, and nobody sees a difference" "$(tables)$(seen)" \
	"table inet netcfgd $expected"
"$ncfg" config rm translation > /dev/null 2>&1
until_true 'nft list table ip nat' 100
check "its file deleted, the table is back and translates" "$(tables)$(seen)" \
	"table inet netcfgd table ip nat $expected"

if [ "$failures" -ne 0 ]; then
	sed 's/^/log: /' "$work/log" | grep -v fuzznetd | tail -40
	sed 's/^/shown: /' "$work/shown"
	echo "nftables_nat_import.sh: $failures check(s) failed"
	exit 1
fi
echo "nftables_nat_import.sh: all checks passed"
