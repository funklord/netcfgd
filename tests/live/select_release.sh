#!/bin/sh
# netcfgd_select.sh, switching away from netcfgd: what netcfgd had set up is
# taken away, by the script's own function and the real `ncfg`, against a real
# kernel in a network namespace of its own (project.md 10.1192).
#
# What it guards: a switch to NetworkManager left netcfgd's firewall filtering
# and its bridge holding the port, with nothing on the machine to show either.
#
# Twice: with netcfgd's record under /run, as OpenRC leaves it, and without,
# as systemd's stop does.
#
# HOW IT STOPS: the one wait is five seconds, the ssh session's stand-in ends by
# itself, and the script's own bound is sixty seconds.
# POSIX sh.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH=$PATH:/usr/sbin:/sbin
export PATH
skip() {
	[ -z "${NCFG_LIVE:-}" ] || { echo "select_release.sh: cannot run: $1" >&2; exit 1; }
	echo "select_release.sh: skipping: $1"
	exit 0
}
if [ "${1:-}" != inside ]; then
	unshare -rnm true 2>/dev/null || skip "no user, network and mount namespaces here"
	command -v nft >/dev/null 2>&1 || skip "no nft to look with"
	command -v python3 >/dev/null 2>&1 || skip "no python3 to hold a connection"
	[ -x "$build/ncfg" ] || skip "ncfg is not built"
	exec unshare -rnm sh "$0" inside
fi
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /mnt
mkdir -p /mnt/bin /mnt/etc /mnt/tmp
TMPDIR=/mnt/tmp
export TMPDIR
ln -s "$(readlink -f "$build/ncfg")" /mnt/bin/ncfg
PATH=/mnt/bin:$PATH
dry=
say() { echo "$*"; }
eval "$(sed -n '/^release_what_it_set() {/,/^}/p' "$repo/packaging/netcfgd_select.sh")"

failures=0
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "       expected: $3"
		echo "       actual:   $2"
		failures=$((failures + 1))
	fi
}
tables() { nft list tables | tr '\n' ' ' | sed 's/ *$//'; }
master() { ip -o link show port0 | sed -n 's/.* master \([^ ]*\) .*/\1/p'; }

ip link set lo up
ip link add port0 type dummy
ip link add other0 type dummy
ip link set other0 up
ip addr add 10.9.9.1/24 dev other0
nft add table inet theirs
cat > /mnt/etc/netcfgd.conf <<'CONF'
device br0 {
	bridge {
		members = ["port0"]
	}
}
interface br0 {
	config = "10.7.7.1/24"
	routes = "default via 10.7.7.254"
}
firewall {
	input {
		policy = "drop"
		accept "established" {
			state = ["established", "related"]
		}
		accept "ssh" {
			protocol = "tcp"
			port     = 22
		}
	}
}
CONF

for record in kept gone; do
	ncfg apply --config-dir /mnt/etc > /mnt/apply 2>&1 || cat /mnt/apply
	check "$record: netcfgd's bridge holds the port" "$(master)" br0
	check "  and its firewall stands beside another's" "$(tables)" "table inet theirs table inet netcfgd"
	if [ "$record" = gone ]; then rm -rf /run/netcfgd; fi
	# Whoever switches a server does it over ssh, which guards its link.
	python3 -c '
import socket, time
s = socket.create_server(("10.7.7.1", 22))
c = socket.create_connection(("10.7.7.1", 22))
a = s.accept()
open("/mnt/connected", "w").close()
time.sleep(30)' &
	session=$!
	waited=0
	while [ ! -e /mnt/connected ] && [ "$waited" -lt 50 ]; do sleep 0.1; waited=$((waited + 1)); done
	mkdir -p /mnt/none
	check "  its link is in use, and an empty configuration alone is refused it" \
		"$(ncfg plan --config-dir /mnt/none --factory-dir /mnt/none 2>&1 | grep -c '^ *refused:.*ssh' | sed 's/^[1-9][0-9]*$/refused/')" refused

	dry=yes
	release_what_it_set > /mnt/said
	check "  a dry run says so" "$(grep -c '^would: ' /mnt/said)" 1
	check "  and changes nothing" "$(master)" br0

	dry=''
	release_what_it_set > /mnt/said
	check "  the switch lets the port go" "$(master)" ""
	check "  the bridge is gone" "$([ -e /sys/class/net/br0 ] && echo there || echo gone)" gone
	check "  the firewall is, and the other program's is not" "$(tables)" "table inet theirs"
	check "  no route is left" "$(ip -4 route show default)" ""
	check "  the other program's address is" "$(ip -4 -o addr show other0 | grep -c 10.9.9.1/24)" 1
	check "  what went is said" "$(grep -c 'link.delete br0' /mnt/said)" 1

	kill "$session" 2>/dev/null || true
	wait "$session" 2>/dev/null || true
	rm -f /mnt/connected
	release_what_it_set > /mnt/said
	check "  a second time there is nothing to say" "$(cat /mnt/said)" ""
	check "  and nothing is left behind" "$(ls -A /mnt/tmp)" ""
done
[ "$failures" -eq 0 ] || { echo "select_release.sh: $failures failed"; exit 1; }
echo "select_release.sh: all passed"
