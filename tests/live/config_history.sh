#!/bin/sh
# The whole configuration kept, backed up and put back (project.md 10.1164).
#
#     unshare -rn sh tests/live/config_history.sh
#
# What a unit test cannot say: that a change which stands is kept by the daemon that
# applied it, that a restore reaches the machine and not only the files, that a window
# nobody confirms puts back netcfgd.conf as well as the drop-ins, and that a backup made
# before `ncfg reset --yes` leaves nothing to plan once it is restored.
#
# HOW IT STOPS: each wait is counted, the daemon is killed by pid in the trap, and the
# namespace goes with the process.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "config_history.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "config_history.sh: skipping: $1"
	exit 0
}

[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net 2>/dev/null)" ]; then
	skip "this makes an interface; run it under \`unshare -rn\`, as the Makefile does"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-history.XXXXXX")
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
export NCFG_SLOT_DIR="$work/slot" NCFG_RESOLV_CONF="$work/resolv.conf"
# A home of its own: started as a person, the daemon would serve beside the node that
# person is already running, and wait for it.
export HOME="$work/home"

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

ncfg() { "$build/ncfg" "$@"; }

# until_is TENTHS WANTED COMMAND...: what it says once it says that, or at the end.
until_is() {
	tenths=$1 wanted=$2
	shift 2
	while [ "$tenths" -gt 0 ]; do
		[ "$("$@" 2>/dev/null)" = "$wanted" ] && break
		sleep 0.1
		tenths=$((tenths - 1))
	done
	"$@" 2>/dev/null || true
}
address() { ip -4 -o addr show dev h0 | awk '{ print $4 }' | tr '\n' ' '; }
kept() { ls "$work/state/history" 2>/dev/null | wc -l | tr -d ' '; }
start_daemon() {
	"$build/netcfgd" >"$work/daemon.log" 2>&1 &
	daemon=$!
	until_is 600 yes sh -c "'$build/ncfg' config list >/dev/null 2>&1 && echo yes" >/dev/null
}
lan() { printf 'interface h0 {\n\tconfig = "%s"\n}\n' "$1"; }

ip link add h0 type dummy
echo '# the machine, as it was' >"$work/etc/netcfgd.conf"
lan 192.0.2.10/24 >"$work/etc/conf.d/lan.conf"
printf 'network "Cafe" {\n\twifi {\n\t\tpsk = "@secret:cafe"\n\t}\n}\n' \
	>"$work/etc/conf.d/cafe.conf"

start_daemon
check "the configuration is applied" "$(until_is 300 '192.0.2.10/24 ' address)" "192.0.2.10/24 "
check "  and kept as the first that stood" "$(until_is 100 1 kept)" "1"

# ---- a change, and back

lan 192.0.2.20/24 | ncfg config put lan --replace >/dev/null
check "a change is applied" "$(until_is 300 '192.0.2.20/24 ' address)" "192.0.2.20/24 "
check "  and kept as the second" "$(until_is 100 2 kept)" "2"
check "the history has both, the newest first, and who" \
	"$(ncfg config history | awk '{ print $1, $4, $5 }' | tr '\n' ';')" \
	"2 root conf.d/lan.conf;1 edited by;"
check "it says what the first would change" \
	"$(ncfg config history show 1 | grep -c '[-+] .config = "192.0.2.[12]0/24"')" "2"
check "what is kept is closed to others" \
	"$(stat -c %a "$work/state/history" "$work/state/history/"* | sort -u | tr '\n' ' ')" "600 700 "

echo '# yesterday, by mistake' >"$work/etc/netcfgd.conf"
ncfg config restore 1 --confirm-within 6 >"$work/restore.out"
check "the first is restored" "$(until_is 300 '192.0.2.10/24 ' address)" "192.0.2.10/24 "
check "  netcfgd.conf with it" "$(cat "$work/etc/netcfgd.conf")" "# the machine, as it was"
check "  the secret this machine has not is named" "$(grep -c '^  cafe$' "$work/restore.out")" "1"
check "  and how to keep it" "$(grep -c 'ncfg confirm' "$work/restore.out")" "1"
check "nobody confirms, and the address goes back" \
	"$(until_is 300 '192.0.2.20/24 ' address)" "192.0.2.20/24 "
check "  the drop-in with it" "$(until_is 50 "$(lan 192.0.2.20/24)" cat "$work/etc/conf.d/lan.conf")" \
	"$(lan 192.0.2.20/24)"
check "  and netcfgd.conf too" "$(cat "$work/etc/netcfgd.conf")" "# yesterday, by mistake"

ncfg config restore 1 --confirm-within 60 >/dev/null
check "restored again" "$(until_is 300 '192.0.2.10/24 ' address)" "192.0.2.10/24 "
tries=0
until ncfg confirm >/dev/null 2>&1 || [ "$tries" -ge 100 ]; do
	sleep 0.1
	tries=$((tries + 1))
done
check "  confirmed, it is kept as the third" "$(until_is 100 3 kept)" "3"
ncfg config restore 3 >"$work/same.out"
check "one that is there already changes nothing" "$(grep -c 'nothing was changed' "$work/same.out")" "1"

echo '# only a comment' >"$work/etc/netcfgd.conf"
ncfg config restore 3 --confirm-within 4 >/dev/null
check "a restore that changes no more than a comment" "$(cat "$work/etc/netcfgd.conf")" \
	"# the machine, as it was"
check "  goes back as well where nobody confirms" \
	"$(until_is 200 '# only a comment' cat "$work/etc/netcfgd.conf")" "# only a comment"
echo '# the machine, as it was' >"$work/etc/netcfgd.conf"

# ---- a disk that died

ncfg config backup "$work/backup.tar" 2>/dev/null
check "a backup is a tar of its files" "$(tar -tf "$work/backup.tar" | sort | tr '\n' ' ')" \
	"conf.d/cafe.conf conf.d/lan.conf netcfgd.conf "
check "  and is written over only where that is said" \
	"$(ncfg config backup "$work/backup.tar" 2>&1 | grep -c -- --replace)" "1"
before=$(cat "$work/etc/netcfgd.conf" "$work/etc/conf.d/"*)
stop_daemon
ncfg reset --yes >/dev/null 2>&1 || true
check "reset leaves no configuration" "$(find "$work/etc" -name '*.conf' | wc -l | tr -d ' ')" "0"
rm -rf "$work/state" "$work/run"
mkdir "$work/run"
check "restored with no daemon running" \
	"$(ncfg config restore - <"$work/backup.tar" | grep -c 'written directly')" "1"
check "  byte for byte" "$(cat "$work/etc/netcfgd.conf" "$work/etc/conf.d/"*)" "$before"
start_daemon
check "  and applied at the next start" "$(until_is 300 '192.0.2.10/24 ' address)" "192.0.2.10/24 "
check "  after which there is nothing to plan" \
	"$(until_is 100 0 sh -c "'$build/ncfg' plan --json | grep -o '\"op\":' | wc -l | tr -d ' '")" "0"

# ---- into a machine that has applied nothing, by its daemon

stop_daemon
rm -rf "$work/state" "$work/run" "$work/etc"
mkdir -p "$work/run" "$work/etc"
start_daemon
ncfg config restore "$work/backup.tar" >"$work/fresh.out" 2>&1 || true
check "an empty machine takes it, with no window it could not have" \
	"$(grep -c "the backup is restored, 3 files" "$work/fresh.out")" "1"
check "  byte for byte" "$(cat "$work/etc/netcfgd.conf" "$work/etc/conf.d/"* 2>/dev/null)" "$before"

# ---- an OpenVPN file netcfgd keeps is a secret as a passphrase is (10.1157)

printf 'client\ndev tun\nremote vpn.example.com 1194\n<key>\nNOT-A-REAL-KEY\n</key>\n' >"$work/office.ovpn"
ncfg tunnel add "$work/office.ovpn" office >/dev/null
ncfg config backup "$work/vpn.tar" 2>"$work/vpn.out"
check "a backup says that a VPN's file is not in it" "$(grep -c '^office$' "$work/vpn.out")" "1"
check "  and it is not" "$(grep -c 'NOT-A-REAL-KEY' "$work/vpn.tar" || true)" "0"
check "  though what names it is" "$(tar -xOf "$work/vpn.tar" conf.d/office.conf | grep -c '@secret:office')" "1"
ncfg tunnel remove office >/dev/null

# ---- an archive from somebody who means harm

mkdir -p "$work/bad/conf.d"
ln -s /etc/passwd "$work/bad/conf.d/lan.conf"
tar -C "$work/bad" -cf "$work/bad.tar" conf.d
check "a link in one is refused" \
	"$(ncfg config restore "$work/bad.tar" 2>&1 | grep -c 'is a link')" "1"
check "  and nothing was changed" "$(cat "$work/etc/netcfgd.conf" "$work/etc/conf.d/"*)" "$before"

if [ "$failures" -gt 0 ]; then
	echo "config_history.sh: $failures failed; the daemon said:"
	tail -40 "$work/daemon.log"
	exit 1
fi
echo "config_history.sh: all checks passed"
