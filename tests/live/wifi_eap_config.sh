#!/bin/sh
# A university's wifi from the file it hands out, by `ncfg wifi add --eap-config`
# (project.md 10.1188): the CA and the server's names, which are what people
# leave out, have to be in what is written.
#
#     unshare -rn sh tests/live/wifi_eap_config.sh
#
# Without a daemon, and through one, which is given the certificate rather than
# a path to it.
#
# HOW IT STOPS: one daemon, killed by pid in the trap; every wait is a count of
# tenths, at most ten seconds.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "wifi_eap_config.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "wifi_eap_config.sh: skipping: $1"
	exit 0
}

[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare -rn"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-eap-config.XXXXXX")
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

file="$repo/client/fuzz/corpus/eap_config/ttls.eap-config"
NCFG_CONFIG_DIR="$work/etc"
NCFG_RUN_DIR="$work/run"
NCFG_WPA_CTRL_DIR="$work/wpa"
export NCFG_CONFIG_DIR NCFG_RUN_DIR NCFG_WPA_CTRL_DIR
mkdir -p "$work/etc" "$work/run" "$work/wpa"
printf 'global { control { root = "any" } }\n' > "$work/etc/netcfgd.conf"

written() {
	check "the server's names are in the block" \
		"$(grep -c 'domain_suffix_match = "radius1.example.ac.uk;radius2.example.ac.uk"' \
			"$work/etc/conf.d/$1.conf")" 1
	check "  and who signed its certificate" "$(grep -c "ca_cert = \"@secret:$2-ca\"" \
		"$work/etc/conf.d/$1.conf")" 1
	check "  which is kept" "$(sed -n 1p "$work/etc/secrets/$2-ca")" "-----BEGIN CERTIFICATE-----"
	check "  the user name has its realm" \
		"$(grep -c 'identity = "ann@example.ac.uk"' "$work/etc/conf.d/$1.conf")" 1
	check "  and the password is kept" "$(cat "$work/etc/secrets/$2")" "canary of the college"
}

echo "== without a daemon =="
check "it asks who one is" "$("$build/ncfg" wifi add --eap-config "$file" 2>&1 < /dev/null |
	grep -c 'ends in @example.ac.uk')" 1
check "a user of another place is refused" "$(echo x | "$build/ncfg" wifi add --eap-config "$file" \
	--identity ann@example.com 2>&1 | grep -c 'of another place')" 1
check "a file that names no server's certificate is refused" "$(echo x | "$build/ncfg" wifi add \
	--eap-config "${file%/*}/untrusted.eap-config" --identity ann 2>&1 |
	grep -c 'anybody could ask for your password')" 1
check "  and nothing was written" "$(ls "$work/etc")" netcfgd.conf
echo "canary of the college" | "$build/ncfg" wifi add --eap-config "$file" --identity ann \
	> "$work/said" 2>&1 || cat "$work/said"
written wifi-eduroam eduroam

echo "== through one =="
"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
tries=0
until [ -S "$work/run/fuzznet.sock" ] && "$build/ncfg" status > /dev/null 2>&1; do
	tries=$((tries + 1))
	[ "$tries" -gt 100 ] && break
	sleep 0.1
done
echo "canary of the college" | "$build/ncfg" wifi add --eap-config "$file" --identity ann \
	--id campus >> "$work/said" 2>&1 || cat "$work/said"
written wifi-campus campus
cp "$work/etc/conf.d/wifi-campus.conf" "$work/before"
echo "canary of the spring" | "$build/ncfg" wifi password campus >> "$work/said" 2>&1 || true
check "its password is changed by its name alone" "$(cat "$work/etc/secrets/campus")" "canary of the spring"
check "  and nothing else is" "$(cmp "$work/before" "$work/etc/conf.d/wifi-campus.conf" && echo same)" same
"$build/ncfg" wifi forget campus > /dev/null
check "forgetting it takes the certificate too" \
	"$(ls "$work/etc/secrets" | tr '\n' ' ')" "eduroam eduroam-ca "
check "no password was said or logged" \
	"$(cat "$work/said" "$work/daemon.log" | grep -c canary || true)" 0

echo
if [ "$failures" -ne 0 ]; then
	tail -20 "$work/daemon.log"
	echo "wifi_eap_config.sh: $failures check(s) failed"
	exit 1
fi
echo "wifi_eap_config.sh: all checks passed"
