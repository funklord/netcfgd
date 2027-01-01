#!/bin/sh
# netcfgd's SNMP engine against net-snmp's agent (project.md 10.1116).
#
#     unshare -rn sh tests/live/snmp_interop.sh
#
# net-snmp is an implementation written apart from ours, so what this shows is
# that the two agree on the wire: BER, the v2c frame, v3's discovery, its keys,
# its digests and its encryption. It runs net-snmp's own `snmpd` on loopback in
# a fresh network namespace, with three v3 users -- SHA with AES, SHA-256 with
# AES, SHA-256 without privacy -- and a v2c community, and puts
# `c/tests/snmp_probe` to it. And the other way round: a value our set wrote is
# read back by net-snmp's own `snmpget`, and one `snmpset` wrote by ours.
#
# HOW IT STOPS: the agent is started once in the background and killed by the
# trap on any exit; every probe waits at most two tries of a second; the wait
# for the agent to answer is 50 tries of 0.1 s. Nothing loops on anything else.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "snmp_interop.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "snmp_interop.sh: skipping: $1"
	exit 0
}
snmpd=/usr/sbin/snmpd
probe="$repo/c/tests/snmp_probe"
[ -x "$snmpd" ] || skip "net-snmp's snmpd is not installed (Debian: snmpd)"
command -v snmpget >/dev/null 2>&1 || skip "net-snmp's snmpget is not installed (Debian: snmp)"
[ -x "$probe" ] || skip "c/tests/snmp_probe is not built (make -C c tests/snmp_probe)"
[ "$(id -u)" = 0 ] || skip "not in a namespace of its own (run under unshare -rn)"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-snmp.XXXXXX")
agent=
cleanup() {
	if [ -n "$agent" ]; then
		kill "$agent" 2>/dev/null || true
		wait "$agent" 2>/dev/null || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
ip link set lo up
port=16161
mkdir -p "$work/persist"
printf 'authpass-sha\n' > "$work/sha.auth"
printf 'privpass-sha\n' > "$work/sha.priv"
printf 'authpass-256\n' > "$work/256.auth"
printf 'privpass-256\n' > "$work/256.priv"
printf 'not-the-password\n' > "$work/wrong"
# The users in the configuration itself: with -C snmpd reads no other file,
# its persistent one included, and turns each createUser into a localized key
# there. No syscontact line: one would make sysContact.0 read-only.
cat > "$work/snmpd.conf" <<CONF
createUser ncfgsha SHA "authpass-sha" AES "privpass-sha"
createUser ncfg256 SHA-256 "authpass-256" AES "privpass-256"
createUser ncfgauth SHA-256 "authpass-256"
agentAddress udp:127.0.0.1:$port
rocommunity public 127.0.0.1
rwcommunity private 127.0.0.1
rwuser ncfgsha priv
rwuser ncfg256 priv
rwuser ncfgauth auth
CONF
SNMP_PERSISTENT_DIR="$work/persist" MIBS= MIBDIRS=/nonexistent \
	"$snmpd" -f -C -c "$work/snmpd.conf" -Lf "$work/snmpd.log" -p "$work/snmpd.pid" \
	-M /nonexistent >/dev/null 2>&1 &
agent=$!

failures=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; failures=$((failures + 1)); }
# What the engine logs goes to a file, so what is matched is what it answered.
probe() { "$probe" -t 1000 "$@" 2>>"$work/probe.log"; }

n=0
until probe -v 2c -c public 127.0.0.1 "$port" get 1.3.6.1.2.1.1.3.0 >/dev/null 2>&1 || [ "$n" -ge 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
if ! kill -0 "$agent" 2>/dev/null; then
	echo "FAIL snmpd did not start:"
	sed 's/^/       /' "$work/snmpd.log" 2>/dev/null | tail -5
	exit 1
fi

# ---------------------------------------------------------------- v2c
said=$(probe -v 2c -c public 127.0.0.1 "$port" get 1.3.6.1.2.1.1.1.0) && rc=0 || rc=$?
case "$rc:$said" in
0:1.3.6.1.2.1.1.1.0\ =\ \"*) ok "v2c: sysDescr.0 read" ;;
*) bad "v2c: sysDescr.0 ($rc): $said" ;;
esac
said=$(probe -v 2c -c public 127.0.0.1 "$port" walk 1.3.6.1.2.1.1) && rc=0 || rc=$?
count=$(printf '%s\n' "$said" | sed -n 's/^walked: //p')
if [ "$rc" = 0 ] && [ "${count:-0}" -ge 7 ] &&
    printf '%s\n' "$said" | grep -q '^1.3.6.1.2.1.1.3.0 = Timeticks'; then
	ok "v2c: the system group walked ($count bindings, sysUpTime among them)"
else
	bad "v2c: walk of system ($rc, ${count:-none}): $(printf '%s' "$said" | tail -2)"
fi
said=$(probe -v 2c -c public 127.0.0.1 "$port" set 1.3.6.1.2.1.1.4.0 s nobody) && rc=0 || rc=$?
case "$rc:$said" in
1:error:*) ok "v2c: a set through the read-only community is refused ($said)" ;;
*) bad "v2c: a set through public ($rc): $said" ;;
esac
said=$(probe -v 2c -c wrong 127.0.0.1 "$port" get 1.3.6.1.2.1.1.1.0) && rc=0 || rc=$?
case "$rc:$said" in
2:error:\ no\ answer*) ok "v2c: a wrong community has no answer, and the probe stops" ;;
*) bad "v2c: a wrong community ($rc): $said" ;;
esac

# ---------------------------------------------------------------- v3
for user in sha 256; do
	auth=SHA
	[ "$user" = 256 ] && auth=SHA-256
	name=ncfg$user
	creds="-v 3 -u $name -a $auth -A $work/$user.auth -x AES -X $work/$user.priv"
	# shellcheck disable=SC2086
	said=$(probe $creds 127.0.0.1 "$port" get 1.3.6.1.2.1.1.1.0) && rc=0 || rc=$?
	case "$rc:$said" in
	0:1.3.6.1.2.1.1.1.0\ =\ \"*) ok "v3 $auth/AES: discovered, keys localized, sysDescr.0 read" ;;
	*) bad "v3 $auth/AES: sysDescr.0 ($rc): $said" ;;
	esac
	# shellcheck disable=SC2086
	said=$(probe $creds 127.0.0.1 "$port" walk 1.3.6.1.2.1.1) && rc=0 || rc=$?
	count=$(printf '%s\n' "$said" | sed -n 's/^walked: //p')
	if [ "$rc" = 0 ] && [ "${count:-0}" -ge 7 ]; then
		ok "v3 $auth/AES: the system group walked, encrypted ($count bindings)"
	else
		bad "v3 $auth/AES: walk ($rc): $(printf '%s' "$said" | tail -1)"
	fi
	# shellcheck disable=SC2086
	said=$(probe $creds 127.0.0.1 "$port" set 1.3.6.1.2.1.1.4.0 s "netcfgd-$user") && rc=0 || rc=$?
	back=$(snmpget -On -Oqv -v 3 -l authPriv -u "$name" -a "$auth" -A "authpass-$user" -x AES \
		-X "privpass-$user" -r 1 -t 1 "127.0.0.1:$port" 1.3.6.1.2.1.1.4.0 2>&1 | tr -d '"') || true
	if [ "$rc" = 0 ] && [ "$back" = "netcfgd-$user" ]; then
		ok "v3 $auth/AES: sysContact.0 set by us, read back by net-snmp's snmpget"
	else
		bad "v3 $auth/AES: set ($rc: $said), snmpget read \"$back\""
	fi
	# shellcheck disable=SC2086
	said=$(probe $creds 127.0.0.1 "$port" set 1.3.6.1.2.1.1.1.0 s nope) && rc=0 || rc=$?
	case "$rc:$said" in
	1:error:\ notWritable\ at\ binding\ 1*) ok "v3 $auth/AES: sysDescr.0 is refused as notWritable" ;;
	*) bad "v3 $auth/AES: a set to sysDescr.0 ($rc): $said" ;;
	esac
done
snmpset -v 3 -l authPriv -u ncfg256 -a SHA-256 -A authpass-256 -x AES -X privpass-256 -r 1 -t 1 \
	"127.0.0.1:$port" 1.3.6.1.2.1.1.6.0 s "set-by-net-snmp" >/dev/null 2>&1 || true
said=$(probe -v 3 -u ncfg256 -a SHA-256 -A "$work/256.auth" -x AES -X "$work/256.priv" 127.0.0.1 \
	"$port" get 1.3.6.1.2.1.1.6.0) && rc=0 || rc=$?
case "$rc:$said" in
0:*'"set-by-net-snmp"') ok "v3: sysLocation.0 set by net-snmp's snmpset, read by us" ;;
*) bad "v3: reading what snmpset wrote ($rc): $said" ;;
esac
said=$(probe -v 3 -u ncfgauth -a SHA-256 -A "$work/256.auth" 127.0.0.1 "$port" get 1.3.6.1.2.1.1.5.0) &&
	rc=0 || rc=$?
case "$rc:$said" in
0:1.3.6.1.2.1.1.5.0\ =\ *) ok "v3 SHA-256 authNoPriv: sysName.0 read" ;;
*) bad "v3 authNoPriv ($rc): $said" ;;
esac

# The refusals: each must be said, by name, and none may hang.
start=$(date +%s)
said=$(probe -v 3 -u ncfgsha -a SHA -A "$work/wrong" -x AES -X "$work/sha.priv" 127.0.0.1 "$port" \
	get 1.3.6.1.2.1.1.1.0) && rc=0 || rc=$?
case "$rc:$said" in
2:*usmStatsWrongDigests*) ok "v3: a wrong authentication password is said as a wrong digest" ;;
*) bad "v3: a wrong password ($rc): $said" ;;
esac
said=$(probe -v 3 -u nosuchuser -a SHA -A "$work/sha.auth" 127.0.0.1 "$port" get 1.3.6.1.2.1.1.1.0) &&
	rc=0 || rc=$?
case "$rc:$said" in
2:*usmStatsUnknownUserNames*) ok "v3: an unknown user is said as one" ;;
*) bad "v3: an unknown user ($rc): $said" ;;
esac
said=$(probe -v 3 -u ncfgauth -a SHA-256 -A "$work/256.auth" -x AES -X "$work/256.priv" 127.0.0.1 \
	"$port" get 1.3.6.1.2.1.1.1.0) && rc=0 || rc=$?
case "$rc:$said" in
2:*usmStatsUnsupportedSecLevels*|2:*no\ answer*)
	ok "v3: authPriv for a user the agent has only authNoPriv for is refused ($(printf '%s' "$said" | cut -c1-60)...)" ;;
*) bad "v3: authPriv for an authNoPriv user ($rc): $said" ;;
esac
said=$(probe -v 3 -u ncfgsha -a SHA -A "$work/sha.auth" -x AES -X "$work/wrong" 127.0.0.1 "$port" \
	get 1.3.6.1.2.1.1.1.0) && rc=0 || rc=$?
case "$rc" in
2) ok "v3: a wrong privacy password gets no data ($(printf '%s' "$said" | cut -c1-70)...)" ;;
*) bad "v3: a wrong privacy password ($rc): $said" ;;
esac
took=$(( $(date +%s) - start ))
if [ "$took" -le 20 ]; then
	ok "the four refusals took ${took} s together, bounded by the probe's tries"
else
	bad "the four refusals took ${took} s"
fi

if [ "$failures" -ne 0 ]; then
	echo "snmp_interop.sh: $failures check(s) failed; snmpd's log:"
	tail -10 "$work/snmpd.log" 2>/dev/null | sed 's/^/       /'
	exit 1
fi
echo "snmp_interop.sh: all checks passed"
