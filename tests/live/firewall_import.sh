#!/bin/sh
# The firewall iptables holds, taken over by netcfgd and given back.
#
#     unshare -rn sh tests/live/firewall_import.sh
#
# project.md 10.1057, through the daemon, as a person does it: shown, refused
# while a rule has no equal, switched to, back by itself when nobody confirms,
# switched to and confirmed, held against a boot script that loads the old
# rules again, and back once more when the file is taken away. `iptables-nft`
# is the iptables here, since x_tables cannot be read from a user namespace;
# the hull rig has the legacy one.
#
# HOW IT STOPS: each wait is counted, the daemon is killed by pid in the trap,
# and the rules go with the namespace.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "firewall_import.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "firewall_import.sh: skipping: $1"
	exit 0
}

[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net 2>/dev/null)" ]; then
	skip "this loads firewall rules; run it under \`unshare -rn\`, as the Makefile does"
fi
command -v iptables-nft-restore >/dev/null 2>&1 || skip "no iptables-nft"
nft list tables >/dev/null 2>&1 || skip "no nft(8), or this namespace cannot use nftables"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-import.XXXXXX")
daemon=
stop_daemon() {
	if [ -n "$daemon" ]; then
		kill "$daemon" 2>/dev/null || true
		wait "$daemon" 2>/dev/null || true
		daemon=
	fi
}
trap 'stop_daemon; rm -rf "$work"' EXIT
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
old_rules() { iptables-nft-save 2>/dev/null | grep -c -- "^-A" || true; }
old_policy() { iptables-nft-save 2>/dev/null | sed -n 's/^:INPUT \([A-Z]*\).*/\1/p' | head -1; }
ours() { nft list table inet netcfgd 2>/dev/null | grep -c 'comment "name=' || true; }
saved() { iptables-nft-save | grep -v '^#' | sed 's/ \[[0-9]*:[0-9]*\]$//'; }

ip link set lo up
cat > "$work/etc/netcfgd.conf" <<'CONF'
device "d0" { kind = "dummy" }
interface "d0" { config = ["10.9.9.1/24"] }
CONF
cat > "$work/rules" <<'RULES'
*nat
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -i d0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.9.9.7:80
-A POSTROUTING -s 192.168.7.0/24 -o d0 -j MASQUERADE
COMMIT
*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:SSH - [0:0]
:f2b-sshd - [0:0]
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p icmp -m icmp --icmp-type 8 -m comment --comment "ping, from anywhere" -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j SSH
-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT
-A INPUT -p tcp -m length --length 0:100 -j ACCEPT
-A SSH -s 10.0.0.3/32 -j ACCEPT
-A SSH -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name SSH --mask 255.255.255.255 --rsource
-A SSH -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 900 --hitcount 9 --name SSH --mask 255.255.255.255 --rsource -j DROP
-A SSH -j ACCEPT
-A f2b-sshd -s 203.0.113.9/32 -j REJECT --reject-with icmp-port-unreachable
-A f2b-sshd -j RETURN
COMMIT
RULES
iptables-nft-restore < "$work/rules"
"$build/netcfgd" --config-dir "$work/etc" --run-dir "$work/run" --factory-dir "$work/factory" \
	> "$work/log" 2>&1 &
daemon=$!
until_true '[ -s "$work/state/standing.json" ] && "$ncfg" status' 150

shown=$("$ncfg" firewall import 2>&1) || true
check "a rule with no equal is shown as left out" \
	"$(printf '%s\n' "$shown" | grep -c 'length --length 0:100')" "2"
check "the guard of two rules is one" "$(printf '%s\n' "$shown" | grep -c 'over = "8/15m"')" "1"
check "translation stays with iptables, its equal here named" \
	"$(printf '%s\n' "$shown" | grep -c 'stays with iptables.*\(nat = true\|port_forward\).*d0')" "2"
check "fail2ban's chain is not to be replaced" \
	"$(printf '%s\n' "$shown" | grep 'replaces' | grep -c 'f2b' || true)" "0"
check "asking changed nothing" "$(old_policy) $(ours)" "DROP 0"
refused=$("$ncfg" firewall import take 2>&1) && refused="not refused"
check "switching is refused while a rule would be lost" \
	"$(printf '%s\n' "$refused" | grep -c 'take anyway')" "1"
check "  and changed nothing" "$(old_policy) $(ours) $(ls "$work/etc/conf.d")" "DROP 0 "

iptables-nft -D INPUT -p tcp -m length --length 0:100 -j ACCEPT
before=$(saved)
until_true '! "$ncfg" firewall import | grep -q length' 50
"$ncfg" firewall import take --confirm-within 6 > "$work/said" 2>&1 || cat "$work/said"
until_true '[ "$(old_policy)" = ACCEPT ]' 100
check "a switch takes iptables' filter out, but fail2ban's" "$(old_policy) $(old_rules)" "ACCEPT 5"
check "  and has netcfgd's in force" "$([ "$(ours)" -gt 8 ] && echo yes)" "yes"
check "  and leaves the interface as it was" "$(ip -br addr show d0 | grep -c 10.9.9.1)" "1"
check "  and nothing left to do" "$("$ncfg" plan 2>&1 | head -1)" "nothing to do"
until_true '[ "$(old_policy)" = DROP ]' 200
check "not confirmed, iptables' rules are back as they were" "$(saved)" "$before"
check "  and netcfgd's are gone" "$(ours)" "0"
check "  with the file and the record" "$(ls "$work/etc/conf.d") $(ls "$work/state" | grep -c replaced || true)" " 0"

"$ncfg" firewall import take > /dev/null 2>&1 || true
until_true '[ "$(old_policy)" = ACCEPT ]' 100
"$ncfg" confirm > /dev/null 2>&1 || true
check "confirmed, it stands" "$(old_policy) $(ls "$work/etc/conf.d")" "ACCEPT firewall.conf"

# What netfilter-persistent does at a boot, after netcfgd.
iptables-nft-restore < "$work/rules"
until_true '[ "$(old_policy)" = ACCEPT ]' 20
check "a boot script that loads them again does not bring them back" "$(old_policy)" "ACCEPT"
# What Debian's nftables service does at a boot, after netcfgd: the tick would
# put it back in five seconds, and the kernel's word for it at once.
nft flush ruleset
until_true '[ "$(ours)" -gt 8 ]' 15
check "a ruleset flushed under netcfgd is back at once" "$([ "$(ours)" -gt 8 ] && echo yes)" "yes"
iptables-nft-restore < "$work/rules"
until_true '[ "$(old_policy)" = ACCEPT ]' 20

stop_daemon
"$build/netcfgd" --config-dir "$work/etc" --run-dir "$work/run" --factory-dir "$work/factory" \
	> "$work/log2" 2>&1 &
daemon=$!
until_true '"$ncfg" status' 150
"$ncfg" config rm firewall > /dev/null 2>&1 || true
until_true '[ "$(old_policy)" = DROP ]' 100
check "the file taken away later, the old firewall is back" "$(saved | sort)" \
	"$(printf '%s\n' "$before" | sort)"
check "  and netcfgd's is gone" "$(ours)" "0"

# A firewall written for nftables, as Debian's /etc/nftables.conf is: the table
# goes whole, sets and all, and comes back whole.
nft flush ruleset
cat > "$work/nftables.conf" <<'NFT'
table inet filter {
	set lan { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 192.168.1.5 } }
	set banned { type ipv4_addr; flags dynamic,timeout; timeout 1h; }
	chain input {
		type filter hook input priority filter; policy drop;
		ct state vmap { established : accept, related : accept, invalid : drop }
		iifname { "lo", "d0" } accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query } accept
		ip saddr @lan tcp dport { 22, 8000-8100 } accept comment "lan services"
		meta l4proto { tcp, udp } th dport 53 accept
		jump guard
		ip saddr @banned drop
	}
	chain guard {
		ip saddr 1.2.3.4 return
		log prefix "guard: " drop
	}
}
table ip nat {
	chain postrouting { type nat hook postrouting priority srcnat; oifname "d0" masquerade; }
}
NFT
nft -f "$work/nftables.conf"
before=$(nft list table inet filter)
shown=$("$ncfg" firewall import 2>&1) || true
check "an nftables table is converted, by its own name" \
	"$(printf '%s\n' "$shown" | grep -c 'replaces = \["nftables:inet/filter"\]')" "1"
check "  a set that bans as it runs is left out, in its author's words" \
	"$(printf '%s\n' "$shown" | grep -c '^  ip saddr @banned drop')" "1"
"$ncfg" firewall import take anyway --confirm-within 6 > "$work/said" 2>&1 || cat "$work/said"
until_true '! nft list table inet filter' 100
check "switched, the table is out" "$(nft list tables | sort | tr '\n' ' ')" \
	"table inet netcfgd table ip nat "
check "  two interfaces are two rules, a map a rule a verdict" \
	"$(nft list chain inet netcfgd input | grep -cE 'iifname "(lo|d0)" counter.* accept|ct state (established|related|invalid) ')" "5"
check "  and nothing left to do" "$("$ncfg" plan 2>&1 | head -1)" "nothing to do"
until_true 'nft list table inet filter' 200
check "not confirmed, the table is back as it was" "$(nft list table inet filter)" "$before"

# A table its program owns, as firewalld's is: the kernel lets nobody else take it
# out while that runs, so offering to would end with both in force.
nft delete table inet filter
mkfifo "$work/owner"
nft -i < "$work/owner" > /dev/null 2>&1 &
owner=$!
exec 7> "$work/owner"
echo 'table inet held { flags owner; chain in { type filter hook input priority 0; policy drop; iif lo accept; }; }' >&7
until_true 'nft list table inet held' 50
if nft list table inet held 2>/dev/null | grep -q 'flags owner'; then
	shown=$("$ncfg" firewall import 2>&1) || true
	until_true '"$ncfg" firewall import | grep -q "inet held"' 80
	shown=$("$ncfg" firewall import 2>&1) || true
	check "a table a running program owns is not offered, and said to be its" \
		"$(printf '%s\n' "$shown" | grep -c 'a running program owns it') $(printf '%s\n' "$shown" | grep -c 'inet/held' || true)" "1 0"
	printf 'firewall {\n\treplaces = ["nftables:inet/held"]\n\tinput { policy = "accept" }\n\tforward { policy = "accept" }\n\toutput { policy = "accept" }\n}\n' \
		> "$work/etc/conf.d/held.conf"
	until_true 'grep -q "inet held. belongs to a running program" "$work"/log*' 100
	check "  and named by hand, the failure says whose it is" \
		"$(cat "$work"/log* | grep -c 'inet held. belongs to a running program' | sed 's/^[1-9].*/said/')" "said"
else
	echo "skip a table owned by a program: this kernel or nft has no such thing"
fi
exec 7>&-
wait "$owner" 2>/dev/null || true
rm -f "$work/etc/conf.d/held.conf"

if [ "$failures" -ne 0 ]; then
	sed 's/^/log: /' "$work/log"
	[ ! -f "$work/log2" ] || sed 's/^/log2: /' "$work/log2"
	echo "firewall_import.sh: $failures check(s) failed"
	exit 1
fi
echo "firewall_import.sh: all checks passed"
