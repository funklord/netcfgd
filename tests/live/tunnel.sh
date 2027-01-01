#!/bin/sh
# A real OpenVPN, told not to install its own routes.
#
#     unshare -rn sh tests/live/tunnel.sh
#
# openvpn.sh checks the lifecycle against a fake daemon that speaks the real
# management protocol. This checks the half a fake cannot: what the *real*
# daemon puts in the environment of the script netcfgd generated, and whether
# what comes back out of it is a route the kernel accepted.
#
# Decision 0047 makes a tunnel's routes netcfgd's and leaves its address with
# the daemon. Decision 0048 says what that costs and how it is done: the daemon
# is started with `--route-noexec` and a `--route-up` script that writes
# `doc/interface-report.md`, and netcfgd installs what the script reported with
# a metric derived from `preference`.
#
# There is no VPN server here and there does not need to be one. Static-key
# point-to-point mode has no handshake, so the tunnel is up as soon as the tun
# device is open -- which is the moment route-up runs. The routes come from the
# config file rather than from a server push, and they reach the script's
# environment by exactly the same road: `--route` and a pushed route are the
# same option list by the time `setenv_routes` sees them.
#
# Not run under NCFG_LIVE, for the reason ap.sh is not: openvpn is a package a
# machine with no VPN has no reason to have, and a missing one is a skip rather
# than a failed suite. To run it against an uninstalled openvpn:
#
#     apt-get download openvpn && dpkg-deb -x openvpn_*.deb /tmp/ovpn
#     PATH=/tmp/ovpn/usr/sbin:$PATH unshare -rn sh tests/live/tunnel.sh

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
export build

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "tunnel.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "tunnel.sh: skipping: $1"
	exit 0
}

# The same search order netcfgd uses, so a test that found openvpn somewhere
# netcfgd does not look cannot pass while netcfgd reports it missing.
find_openvpn() {
	for dir in /usr/sbin /sbin /usr/local/sbin /usr/bin; do
		if [ -x "$dir/openvpn" ]; then
			echo "$dir/openvpn"
			return 0
		fi
	done
	command -v openvpn 2>/dev/null
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
[ -x "$build/ncfg" ] || skip "ncfg is not built"
openvpn=$(find_openvpn) || skip "openvpn is not installed (apt install openvpn | apk add openvpn)"
[ -c /dev/net/tun ] || skip "no /dev/net/tun, so no tunnel can be opened"
command -v openssl >/dev/null 2>&1 \
	|| skip "no openssl (apt install openssl | apk add openssl), needed for the peer's keys"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-tunnel.XXXXXX")
peer=
cleanup() {
	"$build/ncfg" apply > /dev/null 2>&1 || true
	pkill -f "netcfgd-vpn0" 2>/dev/null || true
	if [ -n "$peer" ]; then
		kill "$peer" 2>/dev/null || true
		wait "$peer" 2>/dev/null || true
	fi
	# Retry the removal rather than doing it once. `pkill` returns as soon as
	# the signal is sent, and openvpn writes its pid file and management socket
	# under $work/run on the way out -- so a single `rm -rf` races the daemon it
	# has just asked to stop. busybox's rm then says "Directory not empty",
	# which is a non-zero exit *from a trap*, and therefore a failed `make live`
	# after every check in the script had passed.
	waited=0
	while [ -d "$work" ]; do
		rm -rf "$work" 2>/dev/null && break
		waited=$((waited + 1))
		[ "$waited" -gt 50 ] && break
		sleep 0.1
	done
	if [ -d "$work" ]; then
		echo "note: $work outlived five seconds of trying to remove it" >&2
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
# So a test of DNS delivery does not rewrite the resolver of the machine
# running it.
export NCFG_RESOLV_CONF="$work/resolv.conf"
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

# A real far end, and TLS rather than a static key.
#
# This used `secret` -- a pre-shared static key -- because that brings a tunnel
# up with **no peer at all**, which is the cheapest way to reach the moment
# netcfgd cares about. openvpn 2.7 refuses to start on such a configuration
# ("No tls-client or tls-server option in configuration detected") and 2.8
# removes the mode outright, so on Alpine, which already ships 2.7, this script
# failed 18 checks. `allow-deprecated-insecure-static-crypto` would buy time and
# nothing else: 2.6 rejects the option as unrecognised, so it cannot even be
# written once for both, and 2.8 takes the feature regardless.
#
# So there is a peer now. Peer-to-peer TLS, not client/server: `tls-client` with
# an explicit `ifconfig` keeps the addressing and every `route` and
# `dhcp-option` line exactly where they were, so what this script asserts about
# *netcfgd* is unchanged. Verified identical on 2.6.14 and 2.7.5.
#
# Two self-signed certificates and `peer-fingerprint`, which is openvpn's own
# documented setup without a PKI -- no CA, no `dh`, nothing to expire in a way
# that fails a year from now, since they are minted per run.
for side in peer client; do
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
		-keyout "$work/etc/$side.key" -out "$work/etc/$side.crt" \
		-days 2 -nodes -subj "/CN=$side" >/dev/null 2>&1 \
		|| skip "this openssl will not mint an EC certificate"
done
fingerprint() {
	openssl x509 -fingerprint -sha256 -noout -in "$1" | sed 's/.*=//'
}

cat > "$work/etc/peer.ovpn" <<OVPN
dev tunpeer
dev-type tun
tls-server
dh none
proto udp
port 11940
local 127.0.0.1
# Deliberately *not* 10.8.0.2/10.8.0.1, which would be the matching half of the
# client's point-to-point pair. Both ends live in one network namespace here, so
# the client's peer address would then also be a local address -- and the kernel
# refuses a route whose gateway is one of its own, with EINVAL. That is what
# route.add 10.9.0.0/24 via 10.8.0.2 failed with on the first attempt at this,
# and it is an artefact of the test's topology rather than anything netcfgd does.
#
# Nothing is sent through the tunnel: this script checks what openvpn reports and
# what netcfgd then installs. So the far end only has to complete a TLS handshake
# over loopback, which does not care that the two tun devices disagree about
# addressing.
ifconfig 10.7.0.2 10.7.0.1
cert $work/etc/peer.crt
key $work/etc/peer.key
peer-fingerprint $(fingerprint "$work/etc/client.crt")
data-ciphers AES-256-GCM
keepalive 1 20
verb 3
OVPN
"$openvpn" --config "$work/etc/peer.ovpn" --log "$work/peer.log" &
peer=$!

# The operator's file, which netcfgd hands over unread (decision 0046). Its
# routes stand in for what a server pushes; openvpn puts both in the same
# option list and the script sees no difference.
cat > "$work/etc/work.ovpn" <<OVPN
dev-type tun
tls-client
ifconfig 10.8.0.1 10.8.0.2
cert $work/etc/client.crt
key $work/etc/client.key
peer-fingerprint $(fingerprint "$work/etc/peer.crt")
remote 127.0.0.1
port 11940
nobind
data-ciphers AES-256-GCM
route 10.9.0.0 255.255.255.0
route 10.10.0.0 255.255.0.0 192.168.99.1
dhcp-option DNS 10.0.0.53
dhcp-option DOMAIN corp.example
dhcp-option WINS 10.0.0.7
ping-exit 60
verb 3
OVPN

# A locally configured `dhcp-option` reaches the script's environment in
# exactly the form a pushed one does -- openvpn puts both in foreign_option_N --
# which is what lets this exercise the DNS half without a server.
#
# `routes = "default"` is decision 0048's answer to the one thing openvpn will
# not tell a --route-up script: that the server asked for `redirect-gateway`.
# The record recommends writing it in the document instead, so the recommendation
# is checked here rather than asserted there.
# The host manages its resolver, which is what makes the DNS checks below mean
# something: on a host that manages none, nothing is delivered for any reason
# and "the tunnel's server was not delivered" would pass for the wrong one.
cat > "$work/etc/netcfgd.conf" <<CONF
global { dns { dns_mode = "write_resolv_conf" } }
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
interface vpn0 {
	preference = 700
	routes     = "default"
}
CONF

"$ncfg" apply > "$work/apply.txt" 2>&1 || true

# The tunnel negotiates after the apply returns -- `--daemon` is why the apply
# does not block on it -- so the report arrives later, which is the ordering
# decision 0047 warned about and PPPoE already had.
report="$work/run/reported/vpn0"
waited=0
while [ ! -f "$report" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 100 ] && break
	sleep 0.1
done
check "the real openvpn ran the script netcfgd generated" \
	"$([ -f "$report" ] && echo yes || echo no)" "yes"
if [ ! -f "$report" ]; then
	echo "--- openvpn said:"
	tail -20 "$work/run/openvpn/vpn0.log" 2>/dev/null || true
fi

# The netmask arrives dotted and the report carries a prefix length, which is
# the one conversion the script does. A wrong one here would be a route to
# somewhere else entirely.
check "and reported the route with its mask converted" \
	"$(grep -c '^route=10.9.0.0/24 via 10.8.0.2$' "$report" 2>/dev/null || true)" "1"
# openvpn fills in the gateway even where the config gave none: it becomes the
# tunnel's own endpoint. Where the config *did* give one, that is what comes
# through.
check "and kept the gateway the config named" \
	"$(grep -c '^route=10.10.0.0/16 via 192.168.99.1$' "$report" 2>/dev/null || true)" "1"

# Nothing was installed by openvpn itself, which is what --route-noexec buys.
# Checked before netcfgd's second apply, or the two are indistinguishable.
check "and installed none of them itself" \
	"$(ip -4 route show | grep -c '10\.9\.0\.0/24' || true)" "0"

# The address, which stays with the daemon (decision 0047): openvpn applied it
# and netcfgd neither installs nor removes it.
check "the daemon addressed its own tunnel" \
	"$(ip -4 addr show vpn0 2>/dev/null | grep -c '10\.8\.0\.1' || true)" "1"
check "and the report says nothing about the address" \
	"$(grep -c '^address=' "$report" 2>/dev/null || true)" "0"

# The second apply is the one that installs them, from the report.
"$ncfg" apply > "$work/apply2.txt" 2>&1 || true
check "netcfgd installed the route the daemon negotiated" \
	"$(ip -4 route show 10.9.0.0/24 | grep -c 'dev vpn0' || true)" "1"
# The whole reason for taking them. A metric openvpn chose could not be ranked
# against a wired link's; this one is the number the operator wrote down.
check "with the interface's preference as its metric" \
	"$(ip -4 route show 10.9.0.0/24 | grep -c 'metric 700' || true)" "1"
check "and tagged as netcfgd's, so it can be withdrawn again" \
	"$(ip -4 route show 10.9.0.0/24 | grep -c 'proto 110' || true)" "1"

# The document's own default route down the tunnel: a device route, because a
# tun is point-to-point and needs no gateway -- the same answer a PPPoE session
# gets. This is what an operator writes in place of a `redirect-gateway` the
# daemon will not report, and it is ranked by the same `preference`.
check "a default route written in the document goes down the tunnel" \
	"$(ip -4 route show default | grep -c 'dev vpn0' || true)" "1"
check "with the same preference, so it can be ranked against another uplink" \
	"$(ip -4 route show default | grep -c 'metric 700' || true)" "1"

# ------------------------------------------------------------------- resolvers

# The server named a resolver and also tried to say which names go through it.
# Decision 0049 takes the first and declines the second: where queries go is
# the operator's, in the document, and not a remote party's to push.
check "the daemon's nameserver was reported" \
	"$(grep -c '^dns=10.0.0.53$' "$report" 2>/dev/null || true)" "1"
# And the domain it pushed arrives as a *suffix*, which is 0067 splitting 0049
# in two: what to append to a bare name travels under the same gate as a
# nameserver, and which names go through this tunnel does not travel at all.
check "and the domain it pushed is a search suffix" \
	"$(grep -c '^search=corp.example$' "$report" 2>/dev/null || true)" "1"
check "and never a routing domain, which has no key" \
	"$(grep -c '^domain' "$report" 2>/dev/null || true)" "0"
# Declined, not hidden. Whoever reads this file can see what was suggested --
# `WINS` is here to keep that branch under test now that `DOMAIN` has left it.
check "and what netcfgd declines outright is still visible in the file" \
	"$(grep -c 'the server also said: dhcp-option WINS 10.0.0.7' "$report" \
		2>/dev/null || true)" "1"

# And nothing was delivered, because the document never gave this link a scope.
# This is the failure decision 0007 opens on -- bring up a VPN and every query
# on the machine silently goes to the corporate resolver. The host *is*
# managing its resolver here, so this is a refusal rather than an absence.
# **The control, and it had to move when the product did.** It used to be "the
# file exists", on the assumption that a host managing its resolver always has
# one written. netcfgd does not write a delivery with no servers in it any more
# -- it leaves what is on disk alone, which is the fix for the machine that
# "keeps rewriting an empty resolv.conf making it impossible to fix" -- so with
# nothing delivered there was no file at all, and the control failed against a
# daemon doing exactly the right thing.
#
# What replaces it is netcfgd's own account of the refusal, and it is a stronger
# control than a file: it says the mode is in force, that the delivery was
# computed, and that it came out empty. A host managing no resolver produces no
# such sentence, which is the way the check below could have passed for the
# wrong reason.
check "netcfgd says it is leaving the resolver alone, so this is a refusal" \
	"$("$ncfg" plan 2>&1 | grep -c 'leaving the existing file alone' || true)" "1"
# Zero rather than empty when there is no file: `grep -c` on one that is not
# there prints nothing and exits 2, and `|| true` would make that an empty
# string compared against "0" -- which is how this check reported a blank
# actual beside the control's failure rather than a number.
check "and nothing was delivered, because the document did not ask" \
	"$(grep -c '10.0.0.53' "$work/resolv.conf" 2>/dev/null || echo 0)" "0"

# It arrives the moment the document does ask. A `dns` block on the tunnel is
# the operator saying this link answers for something; the server that answers
# comes from the report. Flat here rather than split, because splitting needs a
# scope-capable resolver and this check is about the gate rather than the mode.
cat > "$work/etc/netcfgd.conf" <<CONF
global { dns { dns_mode = "write_resolv_conf" } }
device vpn0 {
	openvpn { config = "$work/etc/work.ovpn" }
}
interface vpn0 {
	preference = 700
	routes     = "default"
	dns        = "9.9.9.9"
}
CONF
"$ncfg" apply > "$work/dns.txt" 2>&1 || true
check "a dns block on the tunnel is what asks for it" \
	"$(grep -c '^nameserver 10.0.0.53' "$work/resolv.conf" 2>/dev/null || true)" "1"
# Rule 4: the operator's server comes first, the reported one after.
check "and the operator's own server still comes first" \
	"$(grep -n 'nameserver' "$work/resolv.conf" | head -1 | grep -c '9.9.9.9' || true)" "1"

"$ncfg" plan > "$work/replan.txt" 2>&1 || true
check "and the next plan has nothing to do" \
	"$(grep -cE 'route\.' "$work/replan.txt" || true)" "0"

# Stopping. The report goes with the tunnel: a route netcfgd holds for a tunnel
# that is gone black-holes traffic another interface would have carried, which
# is the same failure a stale modem report causes.
cat > "$work/etc/netcfgd.conf" <<'CONF'
device vpn0 { kind = "dummy" }
interface vpn0 { config = "null" }
CONF
"$ncfg" apply > "$work/stop.txt" 2>&1 || true
# "Names no routes" rather than "the file is gone", because both are correct
# and which one happens is a race netcfgd does not control: netcfgd removes the
# report and openvpn's own --down script may write an empty one afterwards,
# whenever it gets round to exiting. The contract gives gone and empty the same
# meaning on purpose, and this is the assertion that holds either way.
#
# Both were seen on this machine across two runs of this script, which is what
# a race looks like when only one side is asserted.
left=$(grep -c '^route=' "$report" 2>/dev/null || true)
check "the report claims no routes once the tunnel is stopped" "${left:-0}" "0"
check "and the routes with it" \
	"$(ip -4 route show | grep -c '10\.9\.0\.0/24' || true)" "0"

echo
if [ "$failures" -eq 0 ]; then
	echo "tunnel.sh: all checks passed"
else
	echo "tunnel.sh: $failures check(s) failed"
	exit 1
fi
