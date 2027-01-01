#!/bin/sh
# Every virtual link netcfgd makes, asked by a ping across it.
#
#     unshare -rn sh tests/live/links_traffic.sh
#
# project.md 10.1074. Each kind had its attributes read back from the kernel and none
# had carried a packet, which is how a router that passed no IPv6 on went unseen
# (10.1072). Two machines, each a namespace, have one cable between them and netcfgd's
# configuration of it at each end: a link of every kind over it, with the two ends'
# addresses. Each is asked by a ping, and one as large as the link says it takes.
#
# HOW IT STOPS: each wait is counted, and the one process kept is killed by pid in the
# trap; the links go with the namespaces.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "links_traffic.sh: FAIL: $1" >&2
		exit 1
	fi
	echo "links_traffic.sh: skipping: $1"
	exit 0
}
[ -x "$build/ncfg" ] || skip "ncfg is not built (make -C c)"
command -v nsenter >/dev/null 2>&1 || skip "no nsenter"
command -v openssl >/dev/null 2>&1 || skip "no openssl, for WireGuard's keys"
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net 2>/dev/null)" ]; then
	skip "this makes links; run it under \`unshare -rn\`, as the Makefile does"
fi
ip link set lo up 2>/dev/null || skip "no namespace to run in (unshare -rn)"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-traffic.XXXXXX")
far=
cleanup() {
	[ -z "$far" ] || { kill "$far" 2>/dev/null || true; wait "$far" 2>/dev/null || true; }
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
		echo "       expected: $3"
		echo "       actual:   $2"
		failures=$((failures + 1))
	fi
}

unshare --net -- sleep 300 &
far=$!
sleep 0.5
there() { nsenter -t "$far" -n "$@"; }
there ip link set lo up
# The cable, two more for a bond, and one for a bridge's port.
for name in cable0 pair0 pair1 port0; do
	ip link add "$name" type veth peer name "$name" netns "$far"
done

key() { # $1 a name: its private key in $work/$1.key, its public one printed
	openssl genpkey -algorithm X25519 -outform DER 2>/dev/null > "$work/$1.der"
	tail -c 32 "$work/$1.der" | base64 > "$work/$1.key"
	openssl pkey -inform DER -in "$work/$1.der" -pubout -outform DER 2>/dev/null | tail -c 32 | base64
}
key one > "$work/one.pub"
key two > "$work/two.pub"

# One end: which of the two it is, the other, and whose keys.
machine() { # $1 my number, $2 the other's, $3 my key, $4 the other's
	dir=$work/$3
	mkdir -p "$dir/etc/secrets" "$dir/run" "$dir/home"
	chmod 700 "$dir/etc/secrets"
	cp "$work/$3.key" "$dir/etc/secrets/wg"
	chmod 600 "$dir/etc/secrets/wg"
	tunnels=
	for mode in gre gretap ipip sit geneve; do
		tunnels="$tunnels
device t-$mode { tunnel { mode = \"$mode\"; remote = \"192.0.2.$2\"; $(
			case $mode in geneve) ;; *) echo "local = \"192.0.2.$1\";" ;; esac
			case $mode in gre | gretap | geneve) echo 'key = 7' ;; esac) } }"
	done
	for mode in ip6gre ip6tnl; do
		tunnels="$tunnels
device t-$mode { tunnel { mode = \"$mode\"; local = \"2001:db8::$1\"; remote = \"2001:db8::$2\" } }"
	done
	cat > "$dir/etc/netcfgd.conf" <<CONF
interface cable0 { config = ["192.0.2.$1/24", "2001:db8::$1/64"] }
device vlan10 { vlan { parent = "cable0"; id = 10 } }
interface vlan10 { config = "10.1.0.$1/24" }
device vx0 { vxlan { id = 100; parent = "cable0"; local = "192.0.2.$1"; remote = "192.0.2.$2"; port = 4789 } }
interface vx0 { config = "10.2.0.$1/24" }
device mv0 { macvlan { parent = "cable0"; mode = "bridge" } }
interface mv0 { config = "10.3.0.$1/24" }
device br0 { bridge { members = ["port0"] } }
interface br0 { config = "10.4.0.$1/24" }
device bond0 { bond { members = ["pair0", "pair1"]; mode = "active-backup"; miimon = 100 } }
interface bond0 { config = "10.5.0.$1/24" }
device wg0 {
	wireguard {
		private_key = "@secret:wg"
		listen_port = 51820
		peer "other" {
			public_key  = "$(cat "$work/$4.pub")"
			endpoint    = "192.0.2.$2:51820"
			allowed_ips = ["10.6.0.0/24", "fd00:6::/64"]
		}
	}
}
interface wg0 { config = ["10.6.0.$1/24", "fd00:6::$1/64"] }
$tunnels
interface t-gre { config = "10.7.0.$1/24" }
interface t-gretap { config = "10.8.0.$1/24" }
interface t-ipip { config = "10.9.0.$1/24" }
interface t-sit { config = "fd00:10::$1/64" }
interface t-geneve { config = "10.11.0.$1/24" }
interface t-ip6gre { config = "10.12.0.$1/24" }
interface t-ip6tnl { config = "fd00:13::$1/64" }
CONF
}
ncfg_at() { # $1 whose, $2... the command
	who=$1
	shift
	NCFG_CONFIG_DIR="$work/$who/etc" NCFG_RUN_DIR="$work/$who/run" NCFG_STATE_DIR="$work/$who/state" \
		NCFG_RESOLV_CONF="$work/$who/resolv.conf" HOME="$work/$who/home" "$@"
}
machine 1 2 one two
machine 2 1 two one
ncfg_at one "$build/ncfg" apply > "$work/one.apply" 2>&1 || true
ncfg_at two nsenter -t "$far" -n "$build/ncfg" apply > "$work/two.apply" 2>&1 || true
check "each end has nothing left to do" \
	"$(ncfg_at one "$build/ncfg" plan 2>/dev/null | head -1) / $(ncfg_at two nsenter -t "$far" -n "$build/ncfg" plan 2>/dev/null | head -1)" \
	"nothing to do / nothing to do"

across() { # $1 what, $2 its link, $3 the address at the far end
	tries=0
	while ! ping -c 1 -W 1 -I "$2" "$3" > /dev/null 2>&1 && [ "$tries" -lt 8 ]; do
		tries=$((tries + 1))
		sleep 0.5
	done
	before=$(cat "/proc/net/dev" | awk -v n="$2:" '$1 == n { print $3 }')
	small=$(ping -c 2 -W 2 -I "$2" "$3" > /dev/null 2>&1 && echo small || echo nothing)
	# A whole packet, and not in pieces: the link's own size, less the headers.
	mtu=$(ip -o link show "$2" | sed 's/.* mtu \([0-9]*\) .*/\1/')
	case $3 in *:*) room=$((mtu - 48)) ;; *) room=$((mtu - 28)) ;; esac
	large=$(ping -c 2 -W 2 -M do -s "$room" -I "$2" "$3" > "$work/large" 2>&1 && echo "and whole" ||
		echo "not whole at $mtu")
	after=$(cat "/proc/net/dev" | awk -v n="$2:" '$1 == n { print $3 }')
	through=$([ "${after:-0}" -gt "${before:-0}" ] && echo "by it" || echo "by another way")
	check "$1" "$small $large $through" "small and whole by it"
}
across "the cable itself" cable0 192.0.2.2
across "a VLAN" vlan10 10.1.0.2
across "a VXLAN" vx0 10.2.0.2
across "a macvlan" mv0 10.3.0.2
across "a bridge" br0 10.4.0.2
across "a bond" bond0 10.5.0.2
across "WireGuard" wg0 10.6.0.2
across "  and IPv6 in it" wg0 fd00:6::2
across "GRE, with a key" t-gre 10.7.0.2
across "ethernet over GRE" t-gretap 10.8.0.2
across "IPv4 in IPv4" t-ipip 10.9.0.2
across "IPv6 in IPv4" t-sit fd00:10::2
across "Geneve" t-geneve 10.11.0.2
across "GRE over IPv6" t-ip6gre 10.12.0.2
across "IPv6 in IPv6" t-ip6tnl fd00:13::2

# The bond goes on by its other cable.
ip link set pair0 down
across "the bond with one cable out" bond0 10.5.0.2

if [ "$failures" -ne 0 ]; then
	grep -vE '^ok ' "$work/one.apply" | sed 's/^/one: /'
	grep -vE '^ok ' "$work/two.apply" | sed 's/^/two: /'
	ncfg_at one "$build/ncfg" plan 2>/dev/null | sed 's/^/plan: /'
	echo "links_traffic.sh: $failures check(s) failed"
	exit 1
fi
echo "links_traffic.sh: all checks passed"
