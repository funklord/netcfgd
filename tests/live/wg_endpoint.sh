#!/bin/sh
# A WireGuard peer named by a host is looked up again when it goes quiet
# (10.979).
#
#     unshare -rmn sh tests/live/wg_endpoint.sh
#
# A peer's endpoint may be a name, which was looked up once, when the peer was
# configured: a home server whose address moved left the tunnel sending to the
# old one for as long as the daemon ran. Two peers here, both named in a hosts
# file this script bind-mounts over /etc/hosts:
#
#   * `far`, which nobody answers for. Its name is moved to another address and
#     the daemon must follow it -- read back with `wg`, not with netcfgd.
#   * `near`, which is a second WireGuard device in this namespace and
#     handshakes. Its name is moved too, and the daemon must NOT follow it: a
#     peer that answers is where it is, wherever a nameserver says.
#
# HOW IT STOPS: one daemon, killed by pid in the trap; every wait is a count
# of tenths with a ceiling, the longest 60 seconds: the daemon's thirty
# between looks at one peer, a tick to start the lookup and one to collect it.
# The hanging lookup is watched for 45 one-second rounds, each `ncfg status`
# under `timeout 2`.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "wg_endpoint.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "wg_endpoint.sh: skipping: $1"
	exit 0
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
command -v wg >/dev/null 2>&1 || skip "no wg(8), which is the reader (wireguard-tools)"
command -v getent >/dev/null 2>&1 || skip "no getent to see the hosts file is read"
[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare -rmn"
ip link add ncfg-wg-probe type wireguard 2>/dev/null || skip "this kernel makes no WireGuard link"
ip link del ncfg-wg-probe

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-wg-endpoint.XXXXXX")
daemon=
cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null
	ip link del wg0 2>/dev/null || true
	ip link del wg1 2>/dev/null || true
	ip link del ncfg-void 2>/dev/null || true
	umount /etc/resolv.conf 2>/dev/null || true
	umount /etc/hosts 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc/secrets" "$work/run"
chmod 700 "$work/etc/secrets"

hosts() {
	# Written in place: the bind mount follows the inode, so a new file would
	# not be what /etc/hosts shows.
	printf '127.0.0.1 localhost\n%s far.netcfgd.test\n%s near.netcfgd.test\n' "$1" "$2" \
		> "$work/hosts"
}
hosts 192.0.2.1 127.0.0.1
mount --bind "$work/hosts" /etc/hosts 2>/dev/null \
	|| skip "cannot bind-mount over /etc/hosts (run under unshare -rmn)"
[ "$(getent hosts far.netcfgd.test | cut -d' ' -f1)" = 192.0.2.1 ] \
	|| skip "this resolver does not read /etc/hosts for names"

python3 -c 'import base64; print(base64.b64encode(bytes(range(1, 33))).decode())' \
	> "$work/etc/secrets/wg0" 2>/dev/null || skip "no python3 to write the key"
chmod 600 "$work/etc/secrets/wg0"
wg0_public=$(wg pubkey < "$work/etc/secrets/wg0")
(umask 077; wg genkey > "$work/wg1.key")
near_public=$(wg pubkey < "$work/wg1.key")
far_public=$(wg genkey | wg pubkey)

cat > "$work/etc/netcfgd.conf" <<CONF
device wg0 {
	wireguard {
		private_key = "@secret:wg0"
		listen_port = 51820
		peer far {
			public_key  = "$far_public"
			allowed_ips = "10.9.1.0/24"
			endpoint    = "far.netcfgd.test:51820"
		}
		peer near {
			public_key  = "$near_public"
			allowed_ips = "10.9.0.1/32"
			endpoint    = "near.netcfgd.test:51821"
			keepalive   = 1
		}
	}
}
interface wg0 {
	config = "10.9.0.2/24"
}
CONF

# The other end of `near`, made with wg(8) and not by netcfgd.
ip link set lo up
ip link add wg1 type wireguard
wg set wg1 private-key "$work/wg1.key" listen-port 51821 \
	peer "$wg0_public" allowed-ips 10.9.0.2/32 endpoint 127.0.0.1:51820
ip addr add 10.9.0.1/24 dev wg1
ip link set wg1 up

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
# `yes` once the condition holds, `no` after $2 tenths of it not holding.
within() {
	waited=0
	until sh -c "$1" 2>/dev/null; do
		waited=$((waited + 1))
		if [ "$waited" -gt "$2" ]; then
			echo no
			return
		fi
		sleep 0.1
	done
	echo yes
}
endpoint_of() {
	wg show wg0 endpoints 2>/dev/null | awk -v key="$1" '$1 == key { print $2 }'
}
at() {
	echo "[ \"\$(wg show wg0 endpoints | awk '\$1 == \"$1\" { print \$2 }')\" = '$2' ]"
}

env NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" \
	"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
check "the daemon puts far where its name said" "$(within "$(at "$far_public" 192.0.2.1:51820)" 150)" yes
check "  and near too" "$(within "$(at "$near_public" 127.0.0.1:51821)" 50)" yes
check "near handshakes" \
	"$(within "wg show wg0 latest-handshakes | awk '\$1 == \"$near_public\" && \$2 > 0' | grep -q ." 100)" yes

hosts 192.0.2.2 192.0.2.3
check "the hosts file now says otherwise" "$(getent hosts far.netcfgd.test | cut -d' ' -f1)" 192.0.2.2

check "far, quiet, is moved where its name now points" \
	"$(within "$(at "$far_public" 192.0.2.2:51820)" 600)" yes
check "  and the daemon says so" "$(grep -c 'now answers 192.0.2.2:51820' "$work/daemon.log")" 1
check "near, answering, is left where it is" "$(endpoint_of "$near_public")" 127.0.0.1:51821
check "  and still handshakes" \
	"$(wg show wg0 latest-handshakes | awk -v k="$near_public" '$1 == k { print ($2 > 0) ? "yes" : "no" }')" yes
check "the plan has nothing to do afterwards" \
	"$(NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" "$build/ncfg" plan 2>&1 | grep -cE '^ +[0-9]+  ')" 0

# A lookup that hangs. `far` leaves the hosts file, and the only nameserver is
# behind a dummy link, which drops what it is sent without a word -- the shape
# of a nameserver behind a tunnel that went quiet. The daemon must go on
# answering while the lookup waits, and the lookup must be seen waiting: a
# child of the daemon, which is what makes the first half mean anything.
printf 'nameserver 10.77.0.53\noptions timeout:5 attempts:2\n' > "$work/resolv.conf"
if mount --bind "$work/resolv.conf" /etc/resolv.conf 2>/dev/null; then
	ip link add ncfg-void type dummy
	ip addr add 10.77.0.1/24 dev ncfg-void
	ip link set ncfg-void up
	printf '127.0.0.1 localhost\n192.0.2.3 near.netcfgd.test\n' > "$work/hosts"
	slow=0
	pending=0
	tries=0
	while [ "$tries" -lt 45 ]; do
		tries=$((tries + 1))
		if ! NCFG_RUN_DIR="$work/run" timeout 2 "$build/ncfg" status > /dev/null 2>&1; then
			slow=$((slow + 1))
		fi
		if [ -n "$(ps -o pid= --ppid "$daemon" 2>/dev/null)" ]; then
			pending=$((pending + 1))
		fi
		sleep 1
	done
	check "a lookup was seen waiting on the dead nameserver" "$([ "$pending" -gt 0 ] && echo yes || echo no)" yes
	check "  and the daemon answered within two seconds throughout" "$slow" 0
	check "  and far stays where it was, the name answering nothing" \
		"$(endpoint_of "$far_public")" 192.0.2.2:51820

	# A peer added while the nameserver is still silent, which is a laptop
	# with a VPN and no network: the apply must come back rather than wait
	# for the resolver, the daemon go on answering, and once the name
	# answers the peer is configured with nobody applying again (10.981).
	late_public=$(wg genkey | wg pubkey)
	sed -i "s|^\t\tpeer near {|\t\tpeer late {\n\t\t\tpublic_key  = \"$late_public\"\n\t\t\tallowed_ips = \"10.9.2.0/24\"\n\t\t\tendpoint    = \"late.netcfgd.test:51820\"\n\t\t}\n\t\tpeer near {|" \
		"$work/etc/netcfgd.conf"
	check "  (the peer is in the configuration)" "$(grep -c "peer late" "$work/etc/netcfgd.conf")" 1
	NCFG_RUN_DIR="$work/run" "$build/ncfg" reload > /dev/null 2>&1 || true
	started=$(date +%s)
	NCFG_RUN_DIR="$work/run" timeout 20 "$build/ncfg" apply > "$work/apply.out" 2>&1 || true
	took=$(( $(date +%s) - started ))
	check "an apply naming a peer the silent nameserver cannot answer comes back within 5 s" \
		"$([ "$took" -le 5 ] && echo yes || echo "no, $took s")" yes
	check "  saying the name is being looked up" \
		"$(grep -c 'late.netcfgd.test' "$work/apply.out" | sed 's/^[1-9][0-9]*$/said/')" said
	check "  and the daemon answers meanwhile" \
		"$(NCFG_RUN_DIR="$work/run" timeout 2 "$build/ncfg" status > /dev/null 2>&1 && echo yes || echo no)" yes
	printf '127.0.0.1 localhost\n192.0.2.3 near.netcfgd.test\n192.0.2.7 late.netcfgd.test\n' > "$work/hosts"
	check "once the name answers, late is configured with nobody applying again" \
		"$(within "$(at "$late_public" 192.0.2.7:51820)" 600)" yes
	umount /etc/resolv.conf 2>/dev/null || true
else
	echo "skip a lookup that hangs: cannot bind-mount over /etc/resolv.conf"
fi

echo
if [ "$failures" -eq 0 ]; then
	echo "wg_endpoint.sh: all checks passed"
else
	echo "wg_endpoint.sh: $failures check(s) failed"
	sed -n '1,60p' "$work/daemon.log"
	exit 1
fi
