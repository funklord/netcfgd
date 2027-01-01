#!/bin/sh
# What was applied is what is found: a second plan has nothing to do.
#
#     unshare -rn sh tests/live/settled.sh [CASE...]
#
# The kernel says some things its own way: a mask nobody wrote, a default route
# with no family, a metric it chose. Compared as written, such a thing is taken
# down and put up again on every pass (project.md 10.974, 10.975), and nothing
# but a real kernel shows it. So each case is a piece of configuration by its
# kernel spelling, applied, and planned once more.
#
# HOW IT STOPS: one daemon, killed on exit; every wait is bounded, and it has a
# case for each block below and no loop beside them.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "settled.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "settled.sh: skipping: $1"
	exit 0
}
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
ip link add probe type dummy 2>/dev/null || skip "no CAP_NET_ADMIN (run under unshare -rn)"
ip link del probe

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-settled.XXXXXX")
daemon=
cleanup() {
	[ -z "${KEEPLOG:-}" ] || cp "$work/daemon.log" "$KEEPLOG"
	[ -z "$daemon" ] || { kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; }
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc/conf.d" "$work/etc/secrets" "$work/run"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_RESOLV_CONF="$work/resolv.conf"
printf 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=' > "$work/etc/secrets/wg"
chmod 600 "$work/etc/secrets/wg"
: > "$work/etc/netcfgd.conf"
"$build/netcfgd" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
until "$build/ncfg" status > /dev/null 2>&1; do
	waited=$((waited + 1))
	[ "$waited" -le 100 ] || skip "the daemon never answered"
	sleep 0.1
done

failures=0
only="$*"
# The case's configuration is on standard input. `d0` and `d1` are there in each.
settled() {
	name=$1
	body=$(cat)
	[ -z "$only" ] || case " $only " in *" $name "*) ;; *) return 0 ;; esac
	if [ -n "${before:-}" ]; then
		printf 'device d0 { kind = "dummy" }\ndevice d1 { kind = "dummy" }\n%s\n' "$before" \
			> "$work/etc/netcfgd.conf"
		"$build/ncfg" reload > /dev/null 2>&1 || true
		"$build/ncfg" apply > /dev/null 2>&1 || true
	fi
	{
		printf 'device d0 { kind = "dummy" }\ndevice d1 { kind = "dummy" }\n'
		printf '%s\n' "$body"
	} > "$work/etc/netcfgd.conf"
	if ! "$build/ncfg" reload > "$work/said" 2>&1 || ! "$build/ncfg" apply > "$work/said" 2>&1; then
		if grep -qiE 'not supported|unknown device type|no such file|EOPNOTSUPP' "$work/said"; then
			echo "skip $name: $(grep -iE 'not supported|unknown|no such|EOPNOTSUPP' "$work/said" | head -1 | cut -c1-150)"
		else
			echo "FAIL $name: it did not apply"
			sed 's/^/       /' "$work/said" | head -8
			failures=$((failures + 1))
		fi
	else
		sleep 0.3
		again=$("$build/ncfg" plan 2>&1 | grep -E '^ +[0-9]+  ' || true)
		if [ -n "${want_on:-}" ]; then
			[ "$(ip route show default | grep -c "dev $want_on ") $(ip -6 route show default | grep -c "dev $want_on ")" = "1 1" ] ||
				again="$again
no default route by $want_on: $(ip route show default; ip -6 route show default)"
		fi
		# Nothing planned is also what an edit netcfgd does not see looks like, so
		# such a case says what the kernel has to have.
		if [ -n "${want_kernel:-}" ] && ! ip -d link show 2>&1 | grep -q "$want_kernel"; then
			again="$again
the kernel does not have: $want_kernel"
		fi
		if [ -z "$again" ]; then
			echo "ok   $name"
		else
			echo "FAIL $name"
			printf '%s\n' "$again" | sed 's/^/       /' | head -8
			failures=$((failures + 1))
		fi
	fi
	printf 'device d0 { kind = "dummy" }\n' > "$work/etc/netcfgd.conf"
	"$build/ncfg" reload > /dev/null 2>&1 || true
	"$build/ncfg" apply > /dev/null 2>&1 || true
}

settled addresses <<'C'
interface d0 { config = ["192.0.2.1/24", "192.0.2.2/24", "198.51.100.1/32", "2001:DB8:0:0::1/64", "fd00::1/128"] }
C
settled address-peer <<'C'
interface d0 { config = "192.0.2.1/32 peer 192.0.2.9/32" }
C
settled routes-v4 <<'C'
interface d0 {
	config = "192.0.2.1/24"
	routes = ["default via 192.0.2.254", "10.0.0.0/8 via 192.0.2.254 metric 5", "10.1.0.0/16 via 192.0.2.254 src 192.0.2.1", "10.2.0.5/32 via 192.0.2.254", "10.3.0.0/16", "10.4.0.0/16 via 192.0.2.254 table 300", "10.5.0.0/16 via 203.0.113.1 onlink"]
}
C
settled routes-v6 <<'C'
interface d0 {
	config = "2001:db8::1/64"
	routes = ["::/0 via 2001:db8::fe", "2001:db8:1::/48 via 2001:db8::fe metric 5", "2001:db8:2::/48", "2001:db8:3::5/128 via fe80::1", "2001:db8:4::/48 via 2001:db8::fe table 300", "2001:DB8:5:0::/64 via 2001:db8::fe src 2001:db8::1"]
}
C
settled default-both <<'C'
interface d0 {
	config = ["192.0.2.1/24", "2001:db8::1/64"]
	routes = ["default via 192.0.2.254", "::/0 via fe80::1", "0.0.0.0/0 via 192.0.2.254 table 9", "::/0 table 9"]
}
C
settled metric-zero <<'C'
interface d0 {
	config = ["192.0.2.1/24", "2001:db8::1/64"]
	routes = ["10.0.0.0/8 metric 0", "2001:db8:1::/48 metric 0"]
}
C
settled preference <<'C'
interface d0 {
	config = ["192.0.2.1/24", "2001:db8::1/64"]
	routes = ["default via 192.0.2.254", "::/0 via fe80::1"]
	preference = 0
}
interface d1 {
	config = "198.51.100.1/24"
	routes = "default via 198.51.100.254"
	preference = 20
}
C
settled rules <<'C'
rule "a" { priority = 100; from = "192.0.2.7"; lookup = 300 }
rule "b" { priority = 101; to = "10.0.0.0/8"; lookup = 300 }
rule "c" { priority = 102; fwmark = 7; lookup = 300 }
rule "d" { priority = 103; fwmark = 7; fwmask = 255; lookup = 300 }
rule "e" { priority = 104; fwmark = 0; fwmask = 255; lookup = 300 }
rule "f" { priority = 105; iif = "d0"; lookup = 300 }
rule "g" { priority = 106; oif = "d1"; lookup = 300 }
rule "h" { priority = 107; from = "0.0.0.0/0"; lookup = 300 }
rule "i" { priority = 108; from = "192.0.2.0/24"; action = "unreachable" }
rule "j" { priority = 109; from = "192.0.2.0/24"; action = "blackhole" }
rule "k" { priority = 110; from = "192.0.2.0/24"; action = "prohibit" }
rule "l" { priority = 111; invert = true; from = "192.0.2.0/24"; lookup = 300 }
C
settled rules-v6 <<'C'
rule "a" { family = "inet6"; priority = 100; from = "2001:db8::7"; lookup = 300 }
rule "b" { family = "inet6"; priority = 101; to = "2001:DB8::/32"; lookup = 300 }
rule "c" { family = "inet6"; priority = 102; from = "::/0"; lookup = 300 }
rule "d" { family = "inet6"; priority = 103; lookup = 254; suppress_prefixlength = 0 }
C
settled device-words <<'C'
device e0 { kind = "dummy"; mac = "02:AA:bb:cc:dd:01"; mtu = 1400 }
interface e0 { config = "null" }
C
settled bridge <<'C'
device br0 {
	bridge { members = ["d0", "d1"]; stp = true; priority = 4096; forward_delay = 4; hello_time = 2; max_age = 10; ageing_time = 100 }
}
interface br0 { config = "192.0.2.1/24" }
C
settled bridge-vlans <<'C'
device br0 {
	bridge { members = ["d0"]; vlan_filtering = true }
}
interface br0 { config = "null" }
C
settled bond <<'C'
device bond0 {
	bond { members = ["d0", "d1"]; mode = "active-backup"; miimon = 100 }
}
interface bond0 { config = "192.0.2.1/24" }
C
settled bond-lacp <<'C'
device bond0 {
	bond { members = ["d0"]; mode = "802.3ad"; miimon = 250 }
}
interface bond0 { config = "null" }
C
# The port in use, as a server's is, put into a bond or a bridge in one edit: its
# address and its route go over with it, and back.
alone='interface d0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = ["default via 192.0.2.254", "::/0 via 2001:db8::fe"] }'
bonded='device bond0 {
	bond { members = ["d0", "d1"]; mode = "active-backup"; miimon = 100 }
}
interface bond0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = ["default via 192.0.2.254", "::/0 via 2001:db8::fe"] }'
bridged='device br0 {
	bridge { members = ["d0"] }
}
interface br0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = ["default via 192.0.2.254", "::/0 via 2001:db8::fe"] }'
moved() { # NAME, what there is before, what is wanted, and the device that then has the route
	before=$2
	want_on=$4
	printf '%s\n' "$3" > "$work/wanted"
	settled "$1" < "$work/wanted"
	before=
	want_on=
}
before=
moved into-a-bond "$alone" "$bonded" bond0
moved out-of-a-bond "$bonded" "$alone" d0
moved into-a-bridge "$alone" "$bridged" br0
moved out-of-a-bridge "$bridged" "$alone" d0
moved bond-to-bridge "$bonded" "$bridged" br0
settled two-uplinks <<'C'
interface d0 { config = "2001:db8::1/64"; routes = "::/0 via 2001:db8::fe" }
interface d1 { config = "2001:db8:1::1/64"; routes = "::/0 via 2001:db8:1::fe" }
C
settled vlan <<'C'
device v5 {
	vlan { parent = "d0"; id = 5 }
}
device v6 {
	vlan { parent = "d0"; id = 6; protocol = "802.1ad" }
}
interface v5 { config = "192.0.2.1/24" }
C
settled vxlan <<'C'
device vx0 {
	vxlan { vni = 42; local = "192.0.2.1"; remote = "192.0.2.9"; port = 4789; parent = "d0" }
}
device vx1 {
	vxlan { vni = 43; remote = "2001:DB8::9" }
}
interface d0 { config = "192.0.2.1/24" }
C
settled tunnels <<'C'
device g0 {
	tunnel { mode = "gre"; local = "192.0.2.1"; remote = "192.0.2.9"; ttl = 64; key = 7 }
}
device g1 {
	tunnel { mode = "gretap"; local = "192.0.2.1"; remote = "192.0.2.8" }
}
device g2 {
	tunnel { mode = "ipip"; local = "192.0.2.1"; remote = "192.0.2.7"; parent = "d0" }
}
device g3 {
	tunnel { mode = "sit"; local = "192.0.2.1"; remote = "192.0.2.6" }
}
device g4 {
	tunnel { mode = "ip6gre"; local = "2001:DB8::1"; remote = "2001:db8::9"; key = 9 }
}
device g5 {
	tunnel { mode = "ip6tnl"; local = "2001:db8::1"; remote = "2001:db8::8" }
}
interface d0 { config = ["192.0.2.1/24", "2001:db8::1/64"] }
C
settled geneve <<'C'
device n0 {
	tunnel { mode = "geneve"; remote = "192.0.2.9"; key = 9 }
}
interface d0 { config = "192.0.2.1/24" }
C
settled macvlan <<'C'
device m0 {
	macvlan { parent = "d0"; mode = "bridge" }
}
device m1 {
	macvlan { parent = "d0"; mode = "private" }
}
interface m0 { config = "192.0.2.1/24" }
C
settled veth <<'C'
device ve0 {
	veth { peer = "ve1" }
}
interface ve0 { config = "192.0.2.1/24" }
interface ve1 { config = "192.0.2.2/24" }
C
settled vrf <<'C'
device red {
	vrf { table = 500 }
}
device e0 { kind = "dummy"; master = "red" }
interface e0 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254 table 500" }
interface red { config = "null" }
C
settled tun <<'C'
device t0 {
	tap { owner = "root"; group = "root" }
}
device t1 {
	tun { }
}
C
settled wireguard <<'C'
device wg0 {
	wireguard {
		private_key = "@secret:wg"
		fwmark = 51820
		peer "a" {
			public_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
			allowed_ips = ["10.9.0.7/32", "0.0.0.0/0", "2001:DB8:0::/48", "::/0"]
			endpoint = "[2001:DB8::1]:51820"
			keepalive = 0
		}
		peer "b" {
			public_key = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
			allowed_ips = ["10.8.0.0/24"]
			keepalive = 25
		}
	}
}
interface wg0 { config = "10.9.0.2/32"; routes = ["10.8.0.0/24", "default table 51820", "::/0 table 51820"] }
C
settled qdisc <<'C'
device e0 { kind = "dummy"; qdisc = "fq_codel" }
interface e0 { config = "192.0.2.1/24" }
C
settled forwarding <<'C'
interface d0 { config = "192.0.2.1/24"; forwarding = true }
C
settled held-down <<'C'
interface d0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = "default via 192.0.2.254"; enabled = false }
C
settled held-down-dhcp <<'C'
interface d0 {
	config = ["192.0.2.1/24", "dhcp"]
	enabled = false
	dhcp_server { range = "192.0.2.10-192.0.2.20" }
}
C

# Edits to what is there already.
edited() { # NAME, before, after
	before=$2
	printf '%s\n' "$3" > "$work/wanted"
	settled "$1" < "$work/wanted"
	before=
}
on_d0='interface d0 { config = ["192.0.2.1/24", "2001:db8::1/64"] }'
edited edit-prefix 'interface d0 { config = "192.0.2.1/24" }' 'interface d0 { config = "192.0.2.1/25" }'
edited edit-gateway 'interface d0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = ["default via 192.0.2.254", "::/0 via 2001:db8::fe"] }' \
	'interface d0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = ["default via 192.0.2.253", "::/0 via 2001:db8::fd"] }'
edited edit-metric 'interface d0 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254 metric 5" }' \
	'interface d0 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254 metric 6" }'
edited edit-subnet 'interface d0 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254" }' \
	'interface d0 { config = "198.51.100.1/24"; routes = "default via 198.51.100.254" }'
edited edit-bond-mode 'device bond0 {
	bond { members = ["d0", "d1"]; mode = "active-backup"; miimon = 100 }
}
interface bond0 { config = "192.0.2.1/24" }' 'device bond0 {
	bond { members = ["d0", "d1"]; mode = "802.3ad"; miimon = 100 }
}
interface bond0 { config = "192.0.2.1/24" }'
edited edit-vlan-id 'device v5 {
	vlan { parent = "d0"; id = 5 }
}
interface v5 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254" }' 'device v5 {
	vlan { parent = "d0"; id = 6 }
}
interface v5 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254" }'
edited edit-vlan-parent 'device v5 {
	vlan { parent = "d0"; id = 5 }
}
interface v5 { config = "192.0.2.1/24" }' 'device v5 {
	vlan { parent = "d1"; id = 5 }
}
interface v5 { config = "192.0.2.1/24" }'
edited edit-kind 'device x0 {
	vlan { parent = "d0"; id = 5 }
}
interface x0 { config = "192.0.2.1/24" }' 'device x0 {
	macvlan { parent = "d0"; mode = "bridge" }
}
interface x0 { config = "192.0.2.1/24" }'
edited edit-macvlan 'device m0 {
	macvlan { parent = "d0"; mode = "bridge" }
}' 'device m0 {
	macvlan { parent = "d0"; mode = "private" }
}'
edited edit-tunnel "$on_d0"'
device g0 {
	tunnel { mode = "gre"; local = "192.0.2.1"; remote = "192.0.2.9"; key = 7 }
}
interface g0 { config = "10.0.0.1/30" }' "$on_d0"'
device g0 {
	tunnel { mode = "gre"; local = "192.0.2.1"; remote = "192.0.2.8"; key = 8; ttl = 9 }
}
interface g0 { config = "10.0.0.1/30" }'
edited edit-vxlan "$on_d0"'
device vx0 {
	vxlan { vni = 42; local = "192.0.2.1"; remote = "192.0.2.9" }
}
interface vx0 { config = "10.0.0.1/24" }' "$on_d0"'
device vx0 {
	vxlan { vni = 43; local = "192.0.2.1"; remote = "192.0.2.8" }
}
interface vx0 { config = "10.0.0.1/24" }'
want_kernel='vrf table 501 '
edited edit-vrf 'device red {
	vrf { table = 500 }
}
interface red { config = "null" }' 'device red {
	vrf { table = 501 }
}
interface red { config = "null" }'
edited edit-vrf-port 'device red {
	vrf { table = 500 }
}
device e0 { kind = "dummy"; master = "red" }
interface e0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = "default via 192.0.2.254 table 500" }
interface red { config = "null" }' 'device red {
	vrf { table = 501 }
}
device e0 { kind = "dummy"; master = "red" }
interface e0 { config = ["192.0.2.1/24", "2001:db8::1/64"]; routes = "default via 192.0.2.254 table 501" }
interface red { config = "null" }'
want_kernel=
edited edit-member 'device br0 {
	bridge { members = ["d0"] }
}
interface br0 { config = "192.0.2.1/24" }' 'device br0 {
	bridge { members = ["d1"] }
}
interface br0 { config = "192.0.2.1/24" }'
want_kernel=' ve2@ve0:'
edited edit-veth 'device ve0 {
	veth { peer = "ve1" }
}
interface ve0 { config = "192.0.2.1/24" }' 'device ve0 {
	veth { peer = "ve2" }
}
interface ve0 { config = "192.0.2.1/24" }'
edited edit-veth-both 'device ve0 {
	veth { peer = "ve1" }
}
interface ve0 { config = "192.0.2.1/24" }
interface ve1 { config = "192.0.2.2/24" }' 'device ve0 {
	veth { peer = "ve2" }
}
interface ve0 { config = "192.0.2.1/24" }
interface ve2 { config = "192.0.2.2/24" }'
want_kernel=
edited vlan-over-bond 'device bond0 {
	bond { members = ["d0"]; mode = "active-backup"; miimon = 100 }
}
device v5 {
	vlan { parent = "bond0"; id = 5 }
}
interface v5 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254" }' 'device v5 {
	vlan { parent = "d0"; id = 5 }
}
interface v5 { config = "192.0.2.1/24"; routes = "default via 192.0.2.254" }'
edited edit-dns 'global { dns { mode = "write_resolv_conf"; servers = ["192.0.2.1"] } }' \
	'global { dns { mode = "write_resolv_conf"; servers = ["192.0.2.2", "2001:DB8::1"]; search = ["a.example"]; options = ["ndots:2"] } }'

# Of the kernel and not of /sys, which may be another namespace's.
number_of() { ip -o link show "$1" 2>/dev/null | cut -d: -f1; }

# A veth's peer that was moved into another network namespace, as a container's
# is, and one device in this namespace with the index the peer has in that one:
# the pair is not to be made again (10.1154), whatever the peer is called there.
moved_peer() {
	[ -z "$only" ] || case " $only " in *" moved-peer "*) ;; *) return 0 ;; esac
	printf 'device ve0 {\n\tveth { peer = "ve1" }\n}\ninterface ve0 { config = "192.0.2.1/24" }\n' \
		> "$work/etc/netcfgd.conf"
	"$build/ncfg" reload > /dev/null 2>&1 || true
	"$build/ncfg" apply > /dev/null 2>&1 || true
	unshare -n sleep 60 &
	holder=$!
	sleep 0.5
	index=$(number_of ve0)
	other=$(number_of ve1)
	ip link set ve1 netns "$holder" || { echo "FAIL moved-peer: could not move it"; failures=$((failures + 1)); return; }
	# The kernel keeps the index in the new namespace, being free there.
	ip link add alias0 index "$other" type dummy
	again=$("$build/ncfg" plan 2>&1 | grep 've0' || true)
	"$build/ncfg" apply > /dev/null 2>&1 || true
	if [ -z "$again" ] && [ "$(number_of ve0)" = "$index" ]; then
		echo "ok   moved-peer"
	else
		echo "FAIL moved-peer: $again"
		failures=$((failures + 1))
	fi
	kill "$holder" 2>/dev/null || true
	wait "$holder" 2>/dev/null || true
	ip link del alias0 2>/dev/null || true
}
moved_peer

echo
if [ "$failures" -eq 0 ]; then
	echo "settled.sh: all checks passed"
else
	echo "settled.sh: $failures failed"
	exit 1
fi
