#!/bin/sh
# A host list at the sizes feeds come in, on a real root netcfgd: that it goes
# in whole, and what it costs to put in, to look at again and to change.
#
# HOW IT STOPS: every apply is under `timeout`; the daemon is killed by pid.
set -u
build=${NCFG_LIVE_BUILD:-/repo/c}
PATH=/usr/sbin:/sbin:$PATH
echo "=== guest: uid $(id -u), kernel $(uname -r), wmem_max $(cat /proc/sys/net/core/wmem_max)"
failures=0
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then echo "ok   $1"; else
		echo "FAIL $1"; echo "       expected: $3"; echo "       actual:   $2"; failures=$((failures + 1)); fi
}
work=$(mktemp -d /tmp/biglist.XXXXXX)
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
mkdir -p "$work/etc" "$work/run"
# 200,000 IPv4 networks that cannot merge, and 50,000 IPv6 ones.
awk 'BEGIN { for (n = 0; n < 200000; n++)
	printf "%d.%d.%d.%d/30\n", 11 + int(n / 2097152), int(n / 8192) % 256, int(n / 32) % 256, (n % 32) * 8 }' > "$work/v4"
awk 'BEGIN { for (n = 0; n < 50000; n++) printf "2001:db8:%x:%x::/65\n", int(n / 60000), n }' > "$work/v6"
config() { # $1 the port of a rule that has nothing to do with the list
	cat > "$NCFG_CONFIG_DIR/netcfgd.conf" <<CONF
host_list "feed" { mac = []; file = ["$work/v4", "$work/v6"] }
device wan0 { kind = "dummy" }
interface wan0 { config = "10.9.9.2/24" }
firewall {
	input {
		policy = "accept"
		drop "feed" { from = "@host_list:feed" }
		accept "web" { protocol = "tcp"; port = $1 }
	}
}
CONF
}
now() { awk '{ printf "%d", $1 * 1000 }' /proc/uptime; }
run() { # $1 a name, the rest a command: how long it took, and its answer in $work/$1
	name=$1; shift
	from=$(now)
	: > "$work/spent"
	bash -c 'TIMEFORMAT="%U s here, %S s in the kernel"; spent=$1; shift; { time timeout 120 "$@" >&3 2>&3; } 3>&1 2> "$spent"' \
		sh "$work/spent" "$@" > "$work/$name" 2>&1
	code=$?
	echo "     $name: $(($(now) - from)) ms ($(cat "$work/spent")), exit $code: $(tail -1 "$work/$name" | cut -c1-150)"
}
count() { nft list set inet netcfgd "$1" 2>/dev/null | grep -o '[0-9a-f:.]*/[0-9]*' | wc -l; }

config 80
run first "$build/ncfg" apply
check "200,000 IPv4 networks are in the kernel" "$(count hosts-feed-4)" 200000
check "and 50,000 IPv6 ones" "$(count hosts-feed-6)" 50000
run again "$build/ncfg" plan
check "and nothing is left to do" "$(grep -c 'nothing to do' "$work/again")" 1

# A rule changed that is not the list's: today the whole list is sent again.
config 8080
run rule "$build/ncfg" apply
check "another rule changes with it in place" "$(nft list table inet netcfgd | grep -c 'dport 8080')" 1
check "and the list is still whole" "$(count hosts-feed-4)" 200000

# One line of the list.
sed -i '1d' "$work/v4"
run line "$build/ncfg" apply
check "a line taken out of the file is out of the set" "$(count hosts-feed-4)" 199999

# The daemon, as it runs: what it holds, and what a pass with nothing to do costs.
"$build/netcfgd" --run-dir "$NCFG_RUN_DIR" --config-dir "$NCFG_CONFIG_DIR" --fuzznet-dir "" > "$work/log" 2>&1 &
pid=$!
sleep 6
cpu() { awk '{ print $14 + $15 }' /proc/$pid/stat; }
before=$(cpu)
for n in 1 2 3 4 5 6 7 8 9 10; do ip link add "d$n" type dummy; ip link del "d$n"; sleep 0.3; done
sleep 2
echo "     daemon: $(awk '/VmHWM|VmRSS/ { printf "%s %s kB ", $1, $2 }' /proc/$pid/status), $(($(cpu) - before)) ticks over 20 link events"
sed -i '1d' "$work/v4"
from=$(now); n=0
touch "$NCFG_CONFIG_DIR/netcfgd.conf"
until [ "$(count hosts-feed-4)" = 199998 ] || [ $n -ge 60 ]; do sleep 0.5; n=$((n + 1)); done
echo "     daemon: a changed file in force after $(($(now) - from)) ms"
check "the daemon takes a changed file" "$(count hosts-feed-4)" 199998
echo "     daemon: $(awk '/VmHWM|VmRSS/ { printf "%s %s kB ", $1, $2 }' /proc/$pid/status)"
kill -TERM $pid; wait $pid 2>/dev/null
tail -5 "$work/log" | cut -c1-200
rm -rf "$work"
[ "$failures" -eq 0 ] || { echo "biglist: $failures check(s) failed"; exit 1; }
echo "biglist: every check passed"
