#!/bin/sh
# Flow offload does not carry a connection past the firewall (project.md 10.1172).
#
#     unshare -rn sh tests/live/offload.sh
#
# This namespace is the router netcfgd configures, with `flow_offload =
# "software"`; a client and a server sit in namespaces of their own on veths.
# iperf3 is run through it: a free client's connection is moved off the
# firewall's path, a capped one is not, one whose rule goes by the clock is not,
# and a transfer that is running stops when its device is blocked. Until
# 10.1172 the cap let 12 Gbit/s through and the blocked transfer went on.
#
# HOW IT STOPS: every iperf3 runs under `timeout` and serves one test (`-1`);
# the namespace holders are `sleep 300`, killed by the EXIT trap.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "offload.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "offload.sh: skipping: $1"
	exit 0
}

[ "$(id -u)" = 0 ] || skip "run it as: unshare -rn sh tests/live/offload.sh"
for tool in nft ip iperf3 python3 nsenter unshare timeout; do
	command -v "$tool" >/dev/null 2>&1 || skip "$tool is not installed"
done
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"

work=$(mktemp -d /tmp/offl.XXXXXX)
holders=
daemon=
cleanup() {
	[ -z "$daemon" ] || kill "$daemon" 2>/dev/null || true
	for pid in $holders; do
		kill "$pid" 2>/dev/null || true
	done
	rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
ncfg="$build/ncfg"

failures=0
check() {
	if [ "$2" = "$3" ]; then
		printf 'ok   %s\n' "$1"
	else
		printf 'FAIL %s\n       expected: %s\n       actual:   %s\n' "$1" "$3" "$2"
		failures=$((failures + 1))
	fi
}

unshare -n sleep 300 &
guest_pid=$!
unshare -n sleep 300 &
up_pid=$!
holders="$guest_pid $up_pid"
own=$(readlink /proc/$$/ns/net)
n=0
while { [ "$(readlink "/proc/$guest_pid/ns/net" 2>/dev/null)" = "$own" ] ||
    [ "$(readlink "/proc/$up_pid/ns/net" 2>/dev/null)" = "$own" ]; } && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
G() { nsenter --net="/proc/$guest_pid/ns/net" "$@"; }
U() { nsenter --net="/proc/$up_pid/ns/net" "$@"; }

ip link set lo up
ip link add zg0 type veth peer name gpeer
ip link set gpeer netns "$guest_pid"
ip link add zw0 type veth peer name upeer
ip link set upeer netns "$up_pid"
G ip link set lo up
G ip addr add 10.81.0.2/24 dev gpeer
G ip link set gpeer up
G ip route add default via 10.81.0.1
U ip link set lo up
U ip addr add 10.82.0.2/24 dev upeer
U ip link set upeer up
U ip route add default via 10.82.0.1


mac=$(G ip link show gpeer | awk '/link.ether/ {print $2}')

apply() { # $1 the forward chain's rules, ahead of the usual one
	cat > "$work/etc/netcfgd.conf" <<CONF
global { flow_offload = "software" }
interface zg0 { config = "10.81.0.1/24"; forwarding = true }
interface zw0 { config = "10.82.0.1/24"; forwarding = true }
firewall {
	input { policy = "accept" }
	forward {
		policy = "drop"
		$1
		accept "established" { state = ["established", "related"] }
		accept "out" { interface = "zg0" }
	}
	output { policy = "accept" }
}
CONF
	"$ncfg" apply > "$work/apply" 2>&1 || { check "the rules apply" "$(cat "$work/apply")" ""; }
}

serve() {
	# Its own process and no shell's child, so that a `kill` reaches it.
	nsenter --net="/proc/$up_pid/ns/net" timeout 20 iperf3 -s -1 -B 10.82.0.2 > /dev/null 2>&1 &
	server=$!
	n=0
	until U sh -c 'ss -ltn 2>/dev/null | grep -q ":5201 "' || [ "$n" -gt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}

# Mbit/s the receiver counted; $1 is `-R` for the server sending, $2 the seconds.
measure() {
	serve
	G timeout 15 iperf3 -c 10.82.0.2 -t "${2:-3}" -J $1 > "$work/iperf.json" 2>/dev/null || true
	wait "$server" 2>/dev/null || true
	python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(int(d["end"]["sum_received"]["bits_per_second"] / 1e6))
except Exception:
    print(-1)
' "$work/iperf.json"
}

# Bytes the firewall counted on the rule that lets established packets by: what
# was offloaded is not in it.
passed() {
	nft list chain inet netcfgd forward | sed -nE 's/.*counter packets [0-9]+ bytes ([0-9]+) accept comment "name=established .*/\1/p'
}

# The first apply makes the links' addresses, the second the flowtable over them.
apply ""
apply ""
check "a router with flow offload applies" "$(grep -c '^FAIL' "$work/apply" || true)" "0"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do" "$(tail -1 "$work/plan")" "nothing to do"
free=$(measure -R)
seen=$(($(passed) / 1000000))
echo "  free: down $free Mbit/s, of which the firewall saw $seen MB"
[ "$free" -gt 200 ] || skip "this machine carries $free Mbit/s, too little to tell"
check "a free client's connection is moved off the firewall's path" \
	"$([ "$seen" -lt $((free * 3 / 8 / 4)) ] && echo moved || echo "$seen MB of $((free * 3 / 8))")" "moved"
nft list ruleset > "$work/saved"
nft flush ruleset
check "the ruleset nft writes of it loads back" "$(nft -f "$work/saved" 2>&1 | head -2)" ""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the plan has nothing to do with what was loaded" "$(tail -1 "$work/plan")" "nothing to do"

for way in "" -R; do
	named=$([ -n "$way" ] && echo receives || echo sends)
	apply ""
	serve
	G timeout 9 iperf3 -c 10.82.0.2 -t 6 -i 1 -b 50M --forceflush $way > "$work/out" 2>&1 &
	client=$!
	sleep 2.5
	apply "drop \"blocked\" { mac = [\"$mac\"] }"
	wait "$client" || true
	# The transfer is not ended for the server, which would keep the port.
	kill "$server" 2>/dev/null || true
	wait "$server" 2>/dev/null || true
	awk '/sec .*bits\/sec/ { split($3, t, "-"); if (t[2] - t[1] < 1.5) print t[1], $7, $8 }' "$work/out" > "$work/seconds"
	check "a device blocked while it $named was at 50 Mbit/s" \
		"$(awk 'NR == 1 { print ($2 > 40 && $3 == "Mbits/sec") ? "was" : $0 }' "$work/seconds")" "was"
	check "  and gets nothing two seconds on" \
		"$(awk '$1 >= 4 && $2 > 0 { print; n = 1 } END { if (!n) print "nothing" }' "$work/seconds")" "nothing"
done

apply 'drop "up" { interface = "zg0"; over = "5mbit" }
		drop "down" { out_interface = "zg0"; over = "5mbit"; over_by = "destination" }'
up=$(measure "" 6)
down=$(measure -R 6)
echo "  capped: up $up Mbit/s, down $down Mbit/s"
check "a client held to 5 Mbit/s is held each way" \
	"$([ "$up" -ge 1 ] && [ "$up" -le 6 ] && [ "$down" -ge 1 ] && [ "$down" -le 6 ] && echo held || echo "$up/$down")" "held"

# A device off the internet by the clock, at an hour that is not now: its
# connections go through the firewall, or they would go on past the hour.
hour=$(date +%H)
from=$(printf '%02d:00' $(((${hour#0} + 5) % 24)))
to=$(printf '%02d:00' $(((${hour#0} + 7) % 24)))
apply "drop \"later\" { mac = [\"$mac\"]; hours = \"$from-$to\" }"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a rule by the clock is read back as it was written" "$(tail -1 "$work/plan")" "nothing to do"
timed=$(measure -R)
seen=$(($(passed) / 1000000))
echo "  by the clock: down $timed Mbit/s, of which the firewall saw $seen MB"
check "a device with hours stays on the firewall's path" \
	"$([ "$seen" -gt $((timed * 3 / 8 / 2)) ] && echo stays || echo "$seen MB of $((timed * 3 / 8))")" "stays"

# A member written into a slot changes a set and no rule, and the table is not
# written again for it: what is offloaded already has to be taken back as well.
apply 'slot "quarantine" { action = "drop"; match = "from" }'
"$build/netcfgd" --fuzznet-dir "" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
n=0
until [ -S "$work/run/netcfgd.sock" ] || [ "$n" -gt 100 ]; do
	sleep 0.1
	n=$((n + 1))
done
for way in "" -R; do
	named=$([ -n "$way" ] && echo receives || echo sends)
	timeout 10 "$ncfg" slot remove quarantine 10.81.0.2 > /dev/null 2>&1 || true
	serve
	G timeout 9 iperf3 -c 10.82.0.2 -t 6 -i 1 -b 50M --forceflush $way > "$work/out" 2>&1 &
	client=$!
	sleep 2.5
	check "a device put in a slot while it $named" \
		"$(timeout 10 "$ncfg" slot add quarantine 10.81.0.2 2>&1)" "added 10.81.0.2 to slot \`quarantine\`"
	wait "$client" || true
	kill "$server" 2>/dev/null || true
	wait "$server" 2>/dev/null || true
	awk '/sec .*bits\/sec/ { split($3, t, "-"); if (t[2] - t[1] < 1.5) print t[1], $7, $8 }' "$work/out" > "$work/seconds"
	check "  was at 50 Mbit/s" \
		"$(awk 'NR == 1 { print ($2 > 40 && $3 == "Mbits/sec") ? "was" : $0 }' "$work/seconds")" "was"
	check "  and gets nothing two seconds on" \
		"$(awk '$1 >= 4 && $2 > 0 { print; n = 1 } END { if (!n) print "nothing" }' "$work/seconds")" "nothing"
done
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the plan has nothing to do" "$(tail -1 "$work/plan")" "nothing to do"

echo
if [ "$failures" -eq 0 ]; then
	echo "offload.sh: all checks passed"
else
	echo "offload.sh: $failures check(s) failed"
	exit 1
fi
