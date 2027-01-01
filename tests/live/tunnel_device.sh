#!/bin/sh
# A phone let onto a WireGuard tunnel this machine serves, against a real kernel.
#
#     unshare -rn sh tests/live/tunnel_device.sh
#
# `ncfg tunnel device` (project.md 10.1158) makes a key pair, picks an address,
# writes the peer and prints the device's own file once. What says it worked is
# not that file's text but a device made of it: a second network namespace is
# given exactly what was printed, by `wg` and not by netcfgd, and has to reach the
# server through the tunnel. And the key in it has to be nowhere afterwards.
#
# HOW IT STOPS: one daemon and one `sleep` holding the other namespace, both under
# timeout and both ended by pid in the trap; every wait is a count of looks.

set -eu
umask 077

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "tunnel_device.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "tunnel_device.sh: skipping: $1"
	exit 0
}

for one in ip wg nsenter ping; do
	command -v "$one" >/dev/null 2>&1 || skip "no $one"
done
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
ip link add wgprobe type wireguard 2>/dev/null || skip "this kernel has no wireguard support"
ip link del wgprobe

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-tunnel-device.XXXXXX")
daemon=
phone=
cleanup() {
	[ -z "$daemon" ] || kill -TERM "$daemon" 2>/dev/null || true
	[ -z "$phone" ] || kill -TERM "$phone" 2>/dev/null || true
	wait 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc/secrets" "$work/etc/conf.d" "$work/run" "$work/wpa"
chmod 700 "$work/etc/secrets"
export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
export NCFG_WPA_CTRL_DIR="$work/wpa"
unset NCFG_FUZZNET_SOCKET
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

ip link set lo up
wg genkey > "$work/etc/secrets/wg0"
chmod 600 "$work/etc/secrets/wg0"
echo '# nothing here' > "$work/etc/netcfgd.conf"
cat > "$work/etc/conf.d/device-wg0.conf" <<CONF
# mine
device wg0 {
	wireguard {
		private_key = "@secret:wg0"
		listen_port = 51820
		peer "laptop" {
			public_key = "$(wg genkey | wg pubkey)"
			allowed_ips = ["10.9.0.2/32", "fd09::2/128"]
		}
	}
}
interface wg0 {
	config = ["10.9.0.1/24", "fd09::1/64"]
}
CONF

timeout -k 2 90 "$build/netcfgd" --no-apply-on-start --fuzznet-dir "" > "$work/log" 2>&1 &
daemon=$!
looks=0
while [ ! -S "$work/run/netcfgd.sock" ] && [ "$looks" -lt 100 ]; do
	looks=$((looks + 1)); sleep 0.1
done

said=$("$ncfg" tunnel device wg0 phone 203.0.113.7 2>&1 || true)
check "before the tunnel is up its key is not known, and that is said" \
	"$(printf '%s' "$said" | grep -c 'not up here')" "1"

"$ncfg" apply > "$work/first.txt" 2>&1 || true
looks=0
while ! grep -q '"public_key"' "$work/run/observed.json" 2>/dev/null && [ "$looks" -lt 100 ]; do
	looks=$((looks + 1)); sleep 0.1
done

said=$("$ncfg" tunnel device wg0 phone 2>&1 || true)
check "with no address reached from outside, one is asked for" \
	"$(printf '%s' "$said" | grep -c 'your router')" "1"
check "  and nothing was written" "$(grep -c phone "$work/etc/conf.d/device-wg0.conf" || true)" "0"

"$ncfg" tunnel device wg0 phone 192.0.2.1 > "$work/phone.conf" 2> "$work/told" || true
check "the file is what comes out, and nothing beside it" "$(head -1 "$work/phone.conf")" "[Interface]"
check "its addresses are the next ones free" \
	"$(sed -n 's/^Address = //p' "$work/phone.conf")" "10.9.0.3/32, fd09::3/128"
check "the port is the tunnel's" "$(sed -n 's/^Endpoint = //p' "$work/phone.conf")" "192.0.2.1:51820"
check "what the file said before is still there" \
	"$(head -1 "$work/etc/conf.d/device-wg0.conf")" "# mine"

key=$(sed -n 's/^PrivateKey = //p' "$work/phone.conf")
check "the server has the public half of that key" \
	"$(grep -cF "$(printf '%s' "$key" | wg pubkey)" "$work/etc/conf.d/device-wg0.conf")" "1"
check "and the private one is in no file and no log here" \
	"$(grep -rlF "$key" "$work/etc" "$work/run" "$work/log" "$work/told" | wc -l)" "0"

said=$("$ncfg" tunnel device wg0 phone 192.0.2.1 2>&1 || true)
check "a second one of that name is refused" "$(printf '%s' "$said" | grep -c 'already')" "1"

"$ncfg" apply > "$work/second.txt" 2>&1 || true

# The phone: another namespace, joined by a cable, holding what was printed.
timeout -k 2 60 unshare -n sleep 60 &
phone=$!
looks=0
# timeout's child is the one inside.
while inside=$(cat "/proc/$phone/task/$phone/children" 2>/dev/null | tr -d ' ') &&
	{ [ -z "$inside" ] || [ "$(readlink "/proc/$inside/ns/net")" = "$(readlink /proc/self/ns/net)" ]; } &&
	[ "$looks" -lt 50 ]; do
	looks=$((looks + 1)); sleep 0.1
done
there() { nsenter -t "$inside" -n "$@"; }
ip link add cable0 type veth peer name cable1
ip link set cable1 netns "$inside"
ip addr add 192.0.2.1/24 dev cable0
ip link set cable0 up
there ip addr add 192.0.2.2/24 dev cable1
there ip link set cable1 up
there ip link add wg1 type wireguard
grep -vE '^(Address|DNS) ' "$work/phone.conf" > "$work/phone.wg"
there wg setconf wg1 "$work/phone.wg"
there ip addr add 10.9.0.3/32 dev wg1
there ip link set wg1 up
there ip route add 10.9.0.0/24 dev wg1
check "a device made of that file reaches the server through the tunnel" \
	"$(there ping -c 3 -W 3 10.9.0.1 > "$work/ping" 2>&1 && echo reached || tail -2 "$work/ping")" "reached"

echo
if [ "$failures" -eq 0 ]; then
	echo "tunnel_device.sh: all checks passed"
else
	tail -5 "$work/log" "$work/second.txt"
	echo "tunnel_device.sh: $failures failed"
	exit 1
fi
