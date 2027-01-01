#!/bin/sh
# A boot whose configuration does not compile gets the last one that stood.
#
#     unshare -rn sh tests/live/standing.sh
#
# project.md 10.1056. Until 2026-12-17 such a start ran with none: no
# interface, no route, no firewall, on a machine that may have had only its
# network to be mended over. The reboot is played by taking away what one
# takes away -- the links, the ruleset and the whole run directory.
#
# HOW IT STOPS: each wait is counted, the daemon is killed by pid in the trap,
# and the namespace goes with the process.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "standing.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "standing.sh: skipping: $1"
	exit 0
}

[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net 2>/dev/null)" ]; then
	skip "this makes an interface; run it under \`unshare -rn\`, as the Makefile does"
fi
nft list tables >/dev/null 2>&1 || skip "no nft(8), or this namespace cannot use nftables"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-standing.XXXXXX")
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
mkdir -p "$work/etc" "$work/run"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_STATE_DIR="$work/state"
export NCFG_SLOT_DIR="$work/slot" NCFG_RESOLV_CONF="$work/resolv.conf"
# A home of its own: started as a person, the daemon would serve beside the
# node that person is already running, and wait for it.
export HOME="$work/home"
mkdir -p "$HOME"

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
start() {
	"$build/netcfgd" --config-dir "$work/etc" --run-dir "$work/run" \
		--factory-dir "$work/factory" > "$work/log" 2>&1 &
	daemon=$!
}
# $1 a shell condition, waited for at most 10 s
until_true() {
	tries=0
	while ! eval "$1" >/dev/null 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 100 ] || return 0
		sleep 0.1
	done
}
reboot() {
	stop_daemon
	ip link del d0 2>/dev/null || true
	nft flush ruleset
	rm -rf "$work/run" "$work/run-confirm" "$work/hooked"
	mkdir -p "$work/run"
}
address() { ip -br addr show d0 2>/dev/null | grep -o '10\.9\.9\.[0-9]*' || true; }
table() { nft list tables | grep -c netcfgd || true; }

cat > "$work/etc/netcfgd.conf" <<CONF
device "d0" { kind = "dummy" }
interface "d0" {
	config = ["10.9.9.1/24"]
	post_up {
		echo ran > $work/hooked
	}
}
firewall {
	input {
		policy = "drop"
		accept "ssh" { protocol = "tcp"; port = 22 }
	}
}
CONF
start
until_true '[ -s "$work/hooked" ] && [ -s "$work/state/standing.json" ]'
check "a configuration is applied" "$(address) $(table)" "10.9.9.1 1"
check "  and kept past the run directory" "$(ls "$work/state" 2>&1)" "history
hooks
standing.json"
check "  readable by its owner alone" "$(stat -c %a "$work/state/standing.json" 2>&1)" "600"
before=$(stat -c %Y.%i "$work/state/standing.json" 2>&1 || true)

reboot
start
until_true '[ -s "$work/hooked" ]'
check "the same one again does not write it again" \
	"$(stat -c %Y.%i "$work/state/standing.json" 2>&1)" "$before"

reboot
echo 'interface "d0" { confg = ["x"] }' > "$work/etc/bad.tmp"
mkdir -p "$work/etc/conf.d"
mv "$work/etc/bad.tmp" "$work/etc/conf.d/bad.conf"
check "a reboot leaves nothing" "$(address) $(table)" " 0"
start
until_true '[ -s "$work/hooked" ]'
check "a start whose configuration does not compile applies the last that stood" \
	"$(address) $(table)" "10.9.9.1 1"
check "  with its hook" "$(cat "$work/hooked" 2>/dev/null)" "ran"
check "  and says so" "$(grep -c 'the last one that was applied is in force until it does' "$work/log")" "1"

rm "$work/etc/conf.d/bad.conf"
sed -i 's/10\.9\.9\.1/10.9.9.2/' "$work/etc/netcfgd.conf"
until_true 'address | grep -qx 10.9.9.2'
check "mended, the configuration itself is followed without a restart" "$(address)" "10.9.9.2"

# With netcfgd down, a client does not write for it on a machine it has run
# (10.1060) -- asked of the machine's own directory, which a tree that is named
# is not. Were this to fail, the namespace's root may not write there either.
stop_daemon
said=$(echo 'host_list "x" { mac = ["02:00:00:00:00:01"] }' |
	env -u NCFG_CONFIG_DIR "$build/ncfg" config put refused - 2>&1) && said="written: $said"
check "with the daemon down, ncfg does not write the machine's configuration" \
	"$(printf '%s\n' "$said" | grep -c 'netcfgd writes this machine.s configuration, and it is not running')" "1"
check "  and a tree somebody names it still does" \
	"$(echo 'host_list "x" { mac = ["02:00:00:00:00:01"] }' |
		"$build/ncfg" config put --config-dir "$work/etc" named - > /dev/null 2>&1; ls "$work/etc/conf.d")" "named.conf"
rm -f "$work/etc/conf.d/named.conf"

reboot
rm -rf "$work/state"
echo 'interface "d0" { confg = ["x"] }' > "$work/etc/conf.d/bad.conf"
start
until_true 'grep -q "running with none" "$work/log"'
check "with nothing kept it says there is no earlier one" \
	"$(grep -c 'there is no earlier one to use' "$work/log")" "1"

if [ "$failures" -ne 0 ]; then
	sed 's/^/log: /' "$work/log"
	echo "standing.sh: $failures check(s) failed"
	exit 1
fi
echo "standing.sh: all checks passed"
