#!/bin/sh
# The wireless networks another program saved, taken over by `ncfg wifi import`
# (project.md 10.1187).
#
#     unshare -rn sh tests/live/wifi_import.sh
#
# Through a daemon, which is the one that may read those files, and without one,
# as a laptop is prepared before it is switched to netcfgd. The files are a tree
# of this script's own, never this machine's: NCFG_SAVED_WIFI_ROOT is where both
# programs look for them.
#
# HOW IT STOPS: one daemon, killed by pid in the trap; every wait is a count of
# tenths, at most ten seconds.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "wifi_import.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "wifi_import.sh: skipping: $1"
	exit 0
}

[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare -rn"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-wifi-import.XXXXXX")
daemon=
cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null && wait "$daemon" 2>/dev/null
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

failures=0
check() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "     expected: $3"
		echo "     got:      $2"
		failures=$((failures + 1))
	fi
}

saved="$work/machine/etc/NetworkManager/system-connections"
mkdir -p "$saved" "$work/machine/etc/wpa_supplicant"
cat > "$saved/Home.nmconnection" <<'CONF'
[connection]
id=Home
type=wifi

[wifi]
mode=infrastructure
ssid=Home

[wifi-security]
key-mgmt=wpa-psk
psk=canary under the mat
CONF
cat > "$saved/Office.nmconnection" <<'CONF'
[connection]
id=Office
type=wifi

[wifi]
ssid=Office

[wifi-security]
key-mgmt=wpa-psk
psk-flags=1
CONF
cat > "$work/machine/etc/wpa_supplicant/wpa_supplicant.conf" <<'CONF'
ctrl_interface=/run/wpa_supplicant
network={
	ssid="Boat"
	psk="canary in the bilge"
}
network={
	ssid="Harbour"
	key_mgmt=NONE
}
CONF

export NCFG_SAVED_WIFI_ROOT="$work/machine"
NCFG_CONFIG_DIR="$work/etc"
NCFG_RUN_DIR="$work/run"
NCFG_WPA_CTRL_DIR="$work/wpa"
export NCFG_CONFIG_DIR NCFG_RUN_DIR NCFG_WPA_CTRL_DIR
mkdir -p "$work/etc" "$work/run" "$work/wpa"
printf 'global { control { root = "any" } }\n' > "$work/etc/netcfgd.conf"

echo "== without a daemon =="
"$build/ncfg" wifi import > "$work/said" 2>&1 || true
check "what can be taken is listed" "$(grep -c '^  \(Home\|Boat\|Harbour\)' "$work/said")" 3
check "  and what is left, with why" "$(grep -c 'Office (NetworkManager): its passphrase is not saved' "$work/said")" 1
check "  and nothing is written" "$(ls "$work/etc")" netcfgd.conf
check "one is taken by its name" \
	"$("$build/ncfg" wifi import take Boat | grep -c '^  Boat (wpa_supplicant)$')" 1
check "  with its passphrase" "$(cat "$work/etc/secrets/Boat")" "canary in the bilge"
check "  for root alone" "$(stat -c %a "$work/etc/secrets/Boat")" 600

echo "== through one =="
"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
tries=0
until "$build/ncfg" status > /dev/null 2>&1 && [ -S "$work/run/fuzznet.sock" ]; do
	tries=$((tries + 1))
	[ "$tries" -gt 100 ] && break
	sleep 0.1
done
# Only the daemon may look now, as where a user of the desktop asks.
"$build/ncfg" wifi import --json > "$work/listed"
check "it says what is here, new and left" \
	"$(grep -o '"state":"[a-z]*"' "$work/listed" | sort | uniq -c | tr -s ' \n' ' ')" \
	' 1 "state":"here" 1 "state":"left" 2 "state":"new" '
check "a name there is not is refused" \
	"$("$build/ncfg" wifi import take Hoem 2>&1 | grep -c 'has a network `Hoem` saved')" 1
"$build/ncfg" wifi import take > "$work/taken"
check "the rest are taken" "$(grep -c '^  \(Home\|Harbour\) (' "$work/taken")" 2
check "  with the passphrase" "$(cat "$work/etc/secrets/Home")" "canary under the mat"
check "  and are in the configuration at once" \
	"$("$build/ncfg" wifi import --json | grep -o '"state":"here"' | wc -l)" 3
check "asked again there is none" \
	"$("$build/ncfg" wifi import take | grep -c 'none to take that is not here')" 1
check "no passphrase is in an answer or in the log" \
	"$(cat "$work/said" "$work/listed" "$work/taken" "$work/daemon.log" | grep -c canary || true)" 0
check "the log says what was taken and from where" \
	"$(grep -c '`Home` is taken over from NetworkManager' "$work/daemon.log")" 1

echo
if [ "$failures" -ne 0 ]; then
	tail -20 "$work/daemon.log"
	echo "wifi_import.sh: $failures check(s) failed"
	exit 1
fi
echo "wifi_import.sh: all checks passed"
