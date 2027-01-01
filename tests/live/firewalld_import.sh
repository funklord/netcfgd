#!/bin/sh
# firewalld's firewall, taken over by netcfgd beside it and then alone.
#
#     unshare -rn sh tests/live/firewalld_import.sh
#
# project.md 10.1064. firewalld holds its table so that nobody else can take it
# out, and the rules go when it stops. So netcfgd's are put beside them first. A
# table it made itself (firewalld.nft) is held here by an `nft -i` as firewalld
# holds it, and a machine on each side asks for the same ports three times: by
# firewalld alone, by both, and by netcfgd alone once the holder has gone. What it
# masquerades and forwards at ext0 goes the same way, a step of its own.
#
# HOW IT STOPS: each wait is counted, and every process is killed by pid in the
# trap; the rules go with the namespace.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "firewalld_import.sh: FAIL: $1" >&2
		exit 1
	fi
	echo "firewalld_import.sh: skipping: $1"
	exit 0
}
[ -x "$build/netcfgd" ] || skip "netcfgd is not built (make -C c)"
command -v nft >/dev/null 2>&1 || skip "no nft"
command -v nsenter >/dev/null 2>&1 || skip "no nsenter"
command -v python3 >/dev/null 2>&1 || skip "no python3"
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net 2>/dev/null)" ]; then
	skip "this loads firewall rules; run it under \`unshare -rn\`, as the Makefile does"
fi
ip link set lo up 2>/dev/null || skip "no namespace to run in (unshare -rn)"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-firewalld.XXXXXX")
pids=
daemon=
cleanup() {
	exec 7>&-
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

unshare --net -- sleep 400 &
public=$!
unshare --net -- sleep 400 &
trusted=$!
unshare --net -- sleep 400 &
external=$!
pids="$public $trusted $external"
sleep 0.5
ip link add pub0 type veth peer name eth0 netns "$public"
ip link add int0 type veth peer name eth0 netns "$trusted"
ip link add ext0 type veth peer name eth0 netns "$external"
on() { # $1 a pid, the rest a command in its namespace
	at=$1
	shift
	nsenter -t "$at" -n "$@"
}
for end in "$public 10.1.2.2/24 10.1.2.1 fd00:1::2/64" "$trusted 10.1.3.2/24 10.1.3.1 fd00:3::2/64" \
	"$external 203.0.113.2/24 203.0.113.1 fd00:4::2/64"; do
	# shellcheck disable=SC2086 # Four words.
	set -- $end
	on "$1" ip link set lo up
	on "$1" ip addr add "$2" dev eth0
	on "$1" ip addr add "$4" dev eth0 nodad
	on "$1" ip link set eth0 up
	on "$1" ip route add default via "$3"
done
# Three more the public side asks from: one elsewhere, and one firewalld drops.
on "$public" ip addr add 10.9.9.9/32 dev eth0
on "$public" ip addr add 192.0.2.9/32 dev eth0
on "$external" ip addr add 198.51.100.9/32 dev eth0
on "$external" ip route del default

cat > "$work/etc/netcfgd.conf" <<'CONF'
device "pub0" { kind = "physical" }
device "int0" { kind = "physical" }
device "ext0" { kind = "physical" }
interface "pub0" {
	config = ["10.1.2.1/24", "fd00:1::1/64"]
	routes = ["10.9.9.9/32", "192.0.2.0/24"]
	forwarding = true
}
interface "int0" { config = ["10.1.3.1/24", "fd00:3::1/64"]; forwarding = true }
interface "ext0" { config = ["203.0.113.1/24"]; routes = ["198.51.100.0/24"]; forwarding = true }
CONF

cat > "$work/serve.py" <<'PY'
import select, socket, sys
held = []
for port in map(int, sys.argv[1:]):
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port)); s.listen(20); held.append(s)
for look in range(3900):
    for s in select.select(held, [], [], 0.1)[0]:
        c, who = s.accept(); c.sendall(who[0].replace("::ffff:", "").encode()); c.close()
PY
cat > "$work/ask.py" <<'PY'
import socket, sys
source, target = sys.argv[1:3]
said = []
for port in map(int, sys.argv[3:]):
    s = socket.socket(socket.AF_INET6 if ":" in target else socket.AF_INET); s.settimeout(1.2)
    try:
        s.bind((source, 0)); s.connect((target, port))
        as_whom = s.recv(64).decode()
        said.append("%d:open" % port + ("" if as_whom == source else " as " + as_whom))
    except socket.timeout:
        said.append("%d:silence" % port)
    except OSError as e:
        said.append("%d:refused" % port)
    s.close()
print(" ".join(said))
PY
ports="22 80 443 5432 8005 8011"
forwards="8443 2222 9000 9001"
# `exec`, so that the pid kept is the server's and not a shell's around it.
# shellcheck disable=SC2086 # One port a word.
(exec python3 -I "$work/serve.py" $ports) &
pids="$pids $!"
# shellcheck disable=SC2086
(exec nsenter -t "$trusted" -n python3 -I "$work/serve.py" $ports) &
pids="$pids $!"
# shellcheck disable=SC2086
(exec nsenter -t "$public" -n python3 -I "$work/serve.py" $ports) &
pids="$pids $!"
# shellcheck disable=SC2086
(exec nsenter -t "$external" -n python3 -I "$work/serve.py" $ports) &
pids="$pids $!"
ask() { # $1 a pid, $2 from, $3 to, $4 the ports where not the usual
	# shellcheck disable=SC2086
	on "$1" python3 -I "$work/ask.py" "$2" "$3" ${4:-$ports}
}
pings() { # $1 a pid, $2 from, $3 to
	if on "$1" ping -c 1 -W 1 -I "$2" "$3" > /dev/null 2>&1; then echo answered; else echo silence; fi
}
seen() {
	echo "public:     $(ask "$public" 10.1.2.2 10.1.2.1) ping $(pings "$public" 10.1.2.2 10.1.2.1)"
	echo "elsewhere:  $(ask "$public" 10.9.9.9 10.1.2.1) ping $(pings "$public" 10.9.9.9 10.1.2.1)"
	echo "drop zone:  $(ask "$public" 192.0.2.9 10.1.2.1) ping $(pings "$public" 192.0.2.9 10.1.2.1)"
	echo "public six: $(ask "$public" fd00:1::2 fd00:1::1) ping $(pings "$public" fd00:1::2 fd00:1::1)"
	echo "trusted:    $(ask "$trusted" 10.1.3.2 10.1.3.1) ping $(pings "$trusted" 10.1.3.2 10.1.3.1)"
	echo "passed on:  $(ask "$public" 10.1.2.2 10.1.3.2)"
	echo "and back:   $(ask "$trusted" 10.1.3.2 10.1.2.2)"
	echo "external:   $(ask "$external" 203.0.113.2 203.0.113.1)"
	echo "forwarded:  $(ask "$external" 203.0.113.2 203.0.113.1 "$forwards")"
	echo "  farther:  $(ask "$external" 198.51.100.9 203.0.113.1 "$forwards")"
	echo "going out:  $(ask "$trusted" 10.1.3.2 203.0.113.2)"
}

"$build/netcfgd" --config-dir "$work/etc" --run-dir "$work/run" --factory-dir "$work/factory" \
	> "$work/log" 2>&1 &
daemon=$!
until_true '[ -s "$work/state/standing.json" ] && "$ncfg" status' 200
until_true '[ "$(pings "$public" 10.1.2.2 10.1.2.1)" = answered ]' 100
until_true '[ "$(pings "$public" 192.0.2.9 10.1.2.1)" = answered ]' 50
until_true '[ "$(pings "$public" fd00:1::2 fd00:1::1)" = answered ]' 50
open="22:open 80:open 443:open 5432:open 8005:open 8011:open"
check "with no firewall everything answers" "$(seen | grep -c "$open")" "8"

# Held as firewalld holds it, where this nft and kernel know how.
mkfifo "$work/holder"
nft -i < "$work/holder" > "$work/holder.out" 2>&1 &
holder=$!
pids="$pids $holder"
exec 7> "$work/holder"
sed 's/^table inet firewalld {/&\n\tflags owner;/' "$repo/tests/live/firewalld.nft" > "$work/owned.nft"
echo "include \"$work/owned.nft\"" >&7
until_true 'nft list chain inet firewalld filter_IN_public_allow | grep -q 5432' 50
if ! nft list table inet firewalld > /dev/null 2>&1; then
	nft -f "$repo/tests/live/firewalld.nft"
fi
seen > "$work/by-firewalld"
check "firewalld alone: its zones are what the two sides see" \
	"$(sed -n '1p;3p' "$work/by-firewalld" | tr '\n' '|')" \
	"public:     22:open 80:open 443:refused 5432:open 8005:open 8011:refused ping answered|drop zone:  22:silence 80:silence 443:silence 5432:silence 8005:silence 8011:silence ping silence|"

until_true '"$ncfg" firewall import | grep -q IN_public' 100
"$ncfg" firewall import > "$work/shown" 2>&1 || true
check "  and what it translates: three forwards, one for its own network, and a masquerade" \
	"$(tail -3 "$work/by-firewalld" | tr '\n' '|')" \
	"forwarded:  8443:open 2222:open 9000:open 9001:refused|  farther:  8443:open 2222:open 9000:refused 9001:refused|going out:  22:open as 203.0.113.1 80:open as 203.0.113.1 443:open as 203.0.113.1 5432:open as 203.0.113.1 8005:open as 203.0.113.1 8011:open as 203.0.113.1|"
check "shown, it is firewalld's, with no chain that says nothing" \
	"$(grep -c 'The firewall firewalld runs' "$work/shown") $(grep -cE '_(pre|log|deny|allow|post)"' "$work/shown" || true)" "1 0"
check "  nothing left out, nothing named to be taken away" \
	"$(grep -cE 'NOT CONVERTED|replaces' "$work/shown" || true)" "0"
check "  and how to stop firewalld" "$(grep -c 'systemctl disable --now firewalld' "$work/shown")" "1"
check "  after what it translates, which follows" "$(grep -c 'which can follow and stops with it' "$work/shown")" "1"

"$ncfg" firewall import take > "$work/said" 2>&1 || cat "$work/said"
until_true 'nft list chain inet netcfgd input | grep -q IN_public' 100
"$ncfg" confirm > /dev/null 2>&1 || true
check "switched, both are there" "$(nft list tables | sort | tr '\n' ' ')" \
	"table inet firewalld table inet netcfgd "
seen > "$work/by-both"
check "  and nobody sees a difference" "$(diff "$work/by-firewalld" "$work/by-both")" ""

until_true '"$ncfg" firewall import | grep -q "^translation"' 100
"$ncfg" firewall import > "$work/shown2" 2>&1 || true
check "asked again, it shows what firewalld translates, and the whole of it" \
	"$(grep -cE '^	(nat = "ipv4"|port_forward "(tcp-8443|tcp-2222|udp-6000-6003|tcp-9000)" \{)$' "$work/shown2") $(grep -cE 'NOT CONVERTED|replaces' "$work/shown2" || true)" "5 0"
"$ncfg" firewall import take > "$work/said" 2>&1 || cat "$work/said"
until_true '[ -f "$work/etc/conf.d/translation.conf" ] && nft list table inet netcfgd | grep -q masquerade' 100
"$ncfg" confirm > /dev/null 2>&1 || true
seen > "$work/by-both"
check "that switched too, nobody sees a difference" "$(diff "$work/by-firewalld" "$work/by-both")" ""
until_true '! "$ncfg" firewall import | grep -q "^translation"' 100
check "  asked again, it says to stop firewalld and offers nothing twice" \
	"$("$ncfg" firewall import 2>&1 | grep -cE '^firewall|^translation|NOT CONV|has firewalld.s rules already')" "1"

exec 7>&-
until_true '! kill -0 "$holder"' 50
nft delete table inet firewalld 2>/dev/null || true
seen > "$work/by-netcfgd"
check "firewalld stopped, netcfgd's alone" "$(nft list tables)" "table inet netcfgd"
check "  and nobody sees a difference" "$(diff "$work/by-firewalld" "$work/by-netcfgd")" ""
until_true '[ "$("$ncfg" plan 2>&1)" = "nothing to do" ]' 100
check "  with nothing left to do" "$("$ncfg" plan 2>&1)" "nothing to do"

if [ "$failures" -ne 0 ]; then
	sed 's/^/log: /' "$work/log" | grep -v fuzznetd | tail -40
	sed 's/^/by firewalld: /' "$work/by-firewalld"
	echo "firewalld_import.sh: $failures check(s) failed"
	exit 1
fi
echo "firewalld_import.sh: all checks passed"
