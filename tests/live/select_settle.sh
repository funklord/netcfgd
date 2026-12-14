#!/bin/sh
# netcfgd_select.sh, judging whose the network is after a switch: its route
# half, lifted out of the script and run against a kernel's real routing table
# in a network namespace of its own (project.md 10.967).
#
# What it guards: `ip route del` deletes the first route that has what it is
# told, and told of an old route already gone it took netcfgd's new one.
#
# HOW IT STOPS: each wait in what it runs is three seconds here.
# POSIX sh.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
if [ "${1:-}" != inside ]; then
	if ! unshare -rnm true 2>/dev/null; then
		[ -z "${NCFG_LIVE:-}" ] || { echo "select_settle.sh: cannot unshare" >&2; exit 1; }
		echo "select_settle.sh: skipping: no user, network and mount namespaces here"
		exit 0
	fi
	exec unshare -rnm sh "$0" inside
fi
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
mkdir -p /run/netcfgd/desired /run/netcfgd/dhcpcd
ip link add e0 type dummy
ip link set e0 up
patience=3 before_routes='' before_leased=''
say() { :; }
run() { "$@"; }
eval "$(grep '^is_old_route() ' "$repo/packaging/netcfgd_select.sh")"
eval "$(grep '^before_at=' "$repo/packaging/netcfgd_select.sh")"
for one in pids_by_comm real_defaults note_before new_route_on leased_since settle; do
	eval "$(sed -n "/^$one() {/,/^}/p" "$repo/packaging/netcfgd_select.sh")"
done
failures=0
ours='default via 10.0.0.1 dev e0 proto dhcp src 10.0.0.11 metric 1002'
check() { # $1 what, $2 settle's answer wanted, $3 the routes wanted
	got=0
	settle || got=1
	routes=$(ip -4 route show default | sed 's/ *$//')
	if [ "$got" = "$2" ] && [ "$routes" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1: $got, and $routes"
		failures=$((failures + 1))
	fi
	rm -f /run/netcfgd/dhcpcd/e0-4.conf /run/netcfgd/desired/e0.json
	ip -4 addr flush dev e0
}
before() { # $1.. the old default route
	ip addr add 10.0.0.11/16 dev e0 valid_lft 500 preferred_lft 500
	ip route add default "$@"
	note_before
}
netcfgds() {
	ln -s x /run/netcfgd/dhcpcd/e0-4.conf
	echo '{}' > /run/netcfgd/desired/e0.json
}

before via 10.0.0.1 dev e0
netcfgds
ip route add $ours
check "dhclient's route goes once netcfgd's client has brought its own" 0 "$ours"

before via 10.0.0.1 dev e0
ip route del default
netcfgds
ip route add $ours
check "and where it went by itself, netcfgd's is not taken for it" 0 "$ours"

before via 10.0.0.1 dev e0 proto dhcp src 10.0.0.11 metric 100
netcfgds
ip addr add 10.0.0.12/16 dev e0 valid_lft 900 preferred_lft 900
other='default via 10.0.0.1 dev e0 proto dhcp src 10.0.0.12 metric 1002'
ip route add $other
check "NetworkManager's goes too, where the new lease is another address" 0 "$other"

old='default via 10.0.0.1 dev e0 proto dhcp src 10.0.0.11 metric 100'
before via 10.0.0.1 dev e0 proto dhcp src 10.0.0.11 metric 100
check "what it left is no success where the configuration names no such port" 1 "$old"

before via 10.0.0.1 dev e0 proto dhcp src 10.0.0.11 metric 100
netcfgds
check "nor where netcfgd's own client never gets a lease" 1 "$old"

before via 10.0.0.1 dev e0 proto dhcp src 10.0.0.11 metric 100
netcfgds
mkdir -p /run/netcfgd/reported
: > /run/netcfgd/reported/e0
check "and a lease that brings the old route word for word is netcfgd's" 0 "$old"
unlink /run/netcfgd/reported/e0

# ConnMan's link-local route on a port a configuration tried before had a client
# on: what that one left in /run stands until netcfgd has read the new one.
ip link add e1 type dummy
ip link set e1 up
ip route add default dev e1 scope link metric 5000
before via 10.0.0.1 dev e0
netcfgds
ip route add $ours
ln -s x /run/netcfgd/dhcpcd/e1-4.conf
echo '{}' > /run/netcfgd/desired/e1.json
(sleep 1; unlink /run/netcfgd/desired/e1.json) &
renamed=$!
check "a client of the configuration before this one is not waited for" 0 \
	"$ours
default dev e1 scope link metric 5000"
wait "$renamed"

# netcfgd's own client already held e0 before the switch -- its daemon ran
# first, as `ncfg wifi add` starts it (funklapthai, 10.1037): settled at once,
# and what ifupdown left beside it goes. The client is `sleep` named dhcpcd,
# its command line set as dhcpcd's own is, and killed below.
mkdir -p /run/fake /run/netcfgd/reported
cp "$(command -v sleep)" /run/fake/dhcpcd
bash -c 'exec -a "dhcpcd: e0 [ip4]" /run/fake/dhcpcd 20' &
held=$!
sleep 0.3
ip addr add 10.0.0.11/16 dev e0 valid_lft 500 preferred_lft 500
ip route add default via 10.0.0.1 dev e0
ip route add $ours
netcfgds
: > /run/netcfgd/reported/e0
note_before
check "netcfgd's client holding the lease before the switch is settled, not waited on" 0 \
	"$ours
default dev e1 scope link metric 5000"
kill "$held" 2>/dev/null || true
wait "$held" 2>/dev/null || true
unlink /run/netcfgd/reported/e0

if [ "$failures" -ne 0 ]; then
	echo "select_settle.sh: $failures check(s) failed"
	exit 1
fi
echo "select_settle.sh: all checks passed"
