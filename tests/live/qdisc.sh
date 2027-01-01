#!/bin/sh
# Root qdiscs against a real kernel.
#
# The check that earns this file is the rate. `TCA_CAKE_BASE_RATE64` is bytes
# per second and every human-facing tool takes bits, so the conversion is a
# division by eight that nothing validates -- send bits and the kernel shapes
# at one eighth of what was asked for, which presents as a slow line rather
# than as a bug.
#
# netcfgd reading back its own number proves nothing about that, because a
# factor of eight wrong in both directions round-trips perfectly. So where
# tc(8) is installed, it is asked independently. That check is the reason the
# rest of this exists.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
export build

# **The C port's reconcile loop runs by default now** (0265), so this probe
# finds nothing and `daemon_flags` stays empty. It is kept rather than deleted
# because it is asked of the binary rather than inferred from the path: a build
# from before that decision still needs the flag, and one that never had it --
# the Rust daemon, which would refuse the option -- is left exactly as it was.
# The probe is dead weight the day nobody builds such a daemon any more.
daemon_flags=
if "$build/netcfgd" --help 2>&1 | grep -q -- '--try-the-c-daemon'; then
	daemon_flags=--try-the-c-daemon
fi
export daemon_flags

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "qdisc.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "qdisc.sh: skipping: $1"
	exit 0
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
[ -x "$build/ncfg" ] || skip "ncfg is not built"

tc=
for candidate in /sbin/tc /usr/sbin/tc; do
	[ -x "$candidate" ] && tc=$candidate && break
done
command -v tc >/dev/null 2>&1 && tc=$(command -v tc)
# nft the same way, for the htb section's firewall rule (10.1008).
nft=
for candidate in /usr/sbin/nft /sbin/nft; do
	[ -x "$candidate" ] && nft=$candidate && break
done
command -v nft >/dev/null 2>&1 && nft=$(command -v nft)

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-qdisc.XXXXXX")
daemon=
cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null || true
	# **Waited for, not just signalled**: `kill` returns before the child has
	# stopped writing, and the `rm` below then races it (doc/journal.md 10.476).
	wait "$daemon" 2>/dev/null || true
	# Retry: a signalled daemon writes on its way out, so a single `rm -rf`
	# races the process the lines above have just asked to stop. A trap that
	# exits non-zero fails the whole run after every check has passed, which is
	# how this surfaced -- three times, in three different scripts.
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

# What netcfgd believes, from its own status output.
qdisc_of() {
	"$ncfg" status 2>/dev/null | awk -v want="$1" '
		/^[^ ]/ { iface = $1 }
		iface == want && $1 == "qdisc" { print $2; found = 1 }
		END { if (!found) print "<none>" }'
}

rate_of() {
	"$ncfg" status 2>/dev/null | awk -v want="$1" '
		/^[^ ]/ { iface = $1 }
		iface == want && $1 == "qdisc" && $3 == "at" { print $4; found = 1 }
		END { if (!found) print "<none>" }'
}

write_config() { cat > "$work/etc/netcfgd.conf"; }

apply() {
	if ! "$ncfg" apply > "$work/apply.log" 2>&1; then
		echo "FAIL apply: $1"
		cat "$work/apply.log"
		failures=$((failures + 1))
	fi
}

start_daemon() {
	"$build/netcfgd" $daemon_flags --no-apply-on-start > "$work/daemon.log" 2>&1 &
	daemon=$!
	waited=0
	while [ ! -e "$work/run/fuzznet.sock" ]; do
		waited=$((waited + 1))
		if [ "$waited" -gt 60 ]; then
			if grep -q 'Operation not permitted' "$work/daemon.log" 2>/dev/null; then
				skip "no CAP_NET_ADMIN (run under unshare -rn)"
			fi
			cat "$work/daemon.log" >&2
			echo "qdisc.sh: the daemon never started" >&2
			exit 1
		fi
		sleep 0.1
	done
}

# veth rather than dummy: a dummy has no transmit queue, so the kernel keeps it
# on `noqueue` and a scheduler set on it would be testing nothing.
write_config <<'CONF'
device veth0 {
	veth   { peer = "veth1" }
	qdisc  = "fq_codel"
}
interface veth0 {
	config = "10.7.0.1/24"
}
CONF

start_daemon
apply "the first apply"
check "the named scheduler is installed" "$(qdisc_of veth0)" "fq_codel"

# Idempotence, against the kernel rather than the fake.
plan=$("$ncfg" plan 2>&1)
check "a second plan has nothing to do" \
	"$(printf '%s' "$plan" | grep -c 'qdisc\.' || true)" "0"

# The rate. Both what netcfgd thinks and -- the point of this file -- what the
# kernel actually holds, read by something that is not netcfgd.
write_config <<'CONF'
device veth0 {
	veth   { peer = "veth1" }
	qdisc {
		kind      = "cake"
		bandwidth = "100mbit"
	}
}
interface veth0 {
	config = "10.7.0.1/24"
}
CONF
apply "shaping the link"
check "the shaping scheduler is installed" "$(qdisc_of veth0)" "cake"
check "netcfgd reports the rate it was given" "$(rate_of veth0)" "100000000"

if [ -n "$tc" ]; then
	# `tc` prints `bandwidth 100Mbit`. A rate sent in bits where bytes were
	# wanted would read as 12Mbit here, and a rate multiplied instead of
	# divided as 800Mbit.
	check "tc(8) agrees about the rate" \
		"$("$tc" qdisc show dev veth0 | sed -n 's/.*bandwidth \([0-9A-Za-z]*\).*/\1/p')" \
		"100Mbit"
	# **Real-time traffic is honoured by the mark it carries** (0321): 100
	# datagrams marked EF and 100 unmarked, sent out of veth0 to a neighbour
	# that is not this namespace's, must land in cake's Voice tin and its
	# Best Effort one. netcfgd writes no diffserv mode, so this is the
	# kernel's default (diffserv3) -- and the check is what fails if netcfgd
	# ever starts writing one, or `wash`, that loses the mark.
	ip link set veth1 up 2>/dev/null
	ip neigh replace 10.7.0.9 lladdr 02:00:00:00:00:09 dev veth0 2>/dev/null
	python3 -I -c '
import socket
for tos in (0xb8, 0x00):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
    for _ in range(100):
        s.sendto(b"x" * 200, ("10.7.0.9", 9))
    s.close()' 2>/dev/null
	voice=$("$tc" -s qdisc show dev veth0 | awk '/Voice/ { col = NF } /^ *pkts/ && col { print $(col); exit }')
	check "packets marked EF land in cake's Voice tin" "$([ "${voice:-0}" -ge 100 ] && echo yes || echo "no: ${voice:-none}")" "yes"
else
	echo "note: no tc(8); the independent rate check did not run"
fi

# Changing only the rate still reshapes: the kind matches, and a comparison
# that stopped there would leave the line at the old number.
write_config <<'CONF'
device veth0 {
	veth   { peer = "veth1" }
	qdisc {
		kind      = "cake"
		bandwidth = "50mbit"
	}
}
interface veth0 {
	config = "10.7.0.1/24"
}
CONF
apply "changing only the rate"
check "a rate change alone is noticed" "$(rate_of veth0)" "50000000"

# An uplink netcfgd masquerades out of: cake has to find each LAN host behind
# the translation, or all of them share one host's portion. Derived from
# `nat = true`, with nothing to write.
write_config <<'CONF'
device veth0 {
	veth   { peer = "veth1" }
	qdisc {
		kind      = "cake"
		bandwidth = "50mbit"
	}
}
interface veth0 {
	config = "10.7.0.1/24"
	nat    = true
}
CONF
apply "masquerading out of the shaped link"
if [ -n "$tc" ]; then
	check "cake on a masqueraded uplink finds hosts behind NAT" \
		"$("$tc" qdisc show dev veth0 | grep -cw 'nat' || true)" "1"
fi
plan=$("$ncfg" plan 2>&1 || true)
check "and the next plan leaves it" "$(printf '%s' "$plan" | grep -c 'qdisc\.' || true)" "0"
check "ncfg status says so" \
	"$("$ncfg" status 2>&1 | grep -c 'qdisc cake at 50000000 bit/s, per host behind NAT' || true)" "1"

# Dropping `qdisc` restores the kernel default rather than leaving cake in
# place. There is no "no qdisc", so this is a replacement, not a removal.
write_config <<'CONF'
device veth0 {
	veth   { peer = "veth1" }
}
interface veth0 {
	config = "10.7.0.1/24"
}
CONF
apply "dropping the qdisc"
check "the kernel default comes back" "$(qdisc_of veth0)" "noqueue"

# And a qdisc netcfgd did not set is not netcfgd's to reset. Without the
# ownership record this would reset every interface whose config is silent
# about queueing, which is most of them.
if [ -n "$tc" ]; then
	# Establish the precondition rather than assume it. A daemon is running and
	# it watches the configuration directory, so the `write_config` above began
	# a reconcile of its own alongside the explicit `apply` -- and that pass is
	# entitled to reset the qdisc, because when it was planned netcfgd still
	# owned the cake it had set. If it lands *after* the line below, it wipes
	# the foreign qdisc this check is about and the check reports that netcfgd
	# reset somebody else's queueing. It does not; it finished its own work
	# late.
	#
	# Seen once, in a full `make live` inside a container, and not reproducible
	# standalone in twelve consecutive runs on two machines -- which is the same
	# shape as `acl.sh`'s one unreproduced failure, and gets the same treatment:
	# the race is real, so the setup waits for it rather than the deadline being
	# widened. Retrying the assignment is what makes it deterministic; a sleep
	# would only make it likely.
	# Wait for the daemon to be *finished* before touching the kernel, not just
	# for the assignment to stick. Retrying until cake was in place closed the
	# window between setting it and the apply, and left the one between that and
	# the check: a reconcile the daemon planned while it still owned the qdisc
	# is entitled to reset it, and landing late it wipes the foreign one.
	#
	# An empty plan is the signal. It says the world already matches the
	# document, which is only true once the daemon's pending pass has landed --
	# so nothing is left in flight to arrive afterwards.
	waited=0
	while [ "$("$ncfg" plan 2>&1 | grep -c 'nothing to do')" != "1" ]; do
		waited=$((waited + 1))
		if [ "$waited" -gt 100 ]; then
			echo "FAIL the daemon settled before the foreign-qdisc check"
			# Dump what netcfgd believes it owns, because that is the thing
			# worth knowing when this fires and it is gone by the time anybody
			# looks. `write_owned` takes no lock and both this script's `ncfg
			# apply` and the daemon call it, so the leading hypothesis is a
			# lost update putting veth0 back into the owned set while the
			# kernel already holds `noqueue` -- after which every plan proposes
			# a reset that changes nothing and this loop, which only plans, can
			# never see it clear.
			#
			# Costs nothing on a passing run and is the whole evidence on a
			# failing one. This has failed twice in four container runs and
			# never on the host, so whoever catches it next gets one chance.
			echo "       what netcfgd believes it owns:"
			find "$work/run" -name '*owned*' -exec sh -c \
				'echo "         $1:"; sed "s/^/           /" "$1"' _ {} \; \
				2>/dev/null || echo "         (no owned-state file found)"
			echo "       ten seconds and a plan still has work in it:"
			"$ncfg" plan 2>&1 | sed 's/^/       /' | head -6
			failures=$((failures + 1))
			break
		fi
		sleep 0.1
	done
	waited=0
	while :; do
		"$tc" qdisc replace dev veth0 root cake bandwidth 30mbit
		sleep 0.3
		[ "$(qdisc_of veth0)" = "cake" ] && break
		waited=$((waited + 1))
		if [ "$waited" -gt 20 ]; then
			echo "FAIL could not put a foreign qdisc in place to test with"
			failures=$((failures + 1))
			break
		fi
	done
	apply "an apply that says nothing about queueing"
	check "somebody else's qdisc is left alone" "$(qdisc_of veth0)" "cake"

	# ---------------------------------------------------------------------
	# And the same two answers after the ownership record is gone, which is
	# what a restart does to it.
	#
	# Until 0137 both answers came out of `/run/netcfgd/owned.json` alone, so
	# losing it turned the qdisc into a one-way door: netcfgd would set one
	# and never be able to reset it. netcfgd stamps handle `6e:` on the qdiscs
	# it installs now, so the kernel carries the answer -- and the foreign
	# `cake` above, which wears whatever handle tc assigned it, must still be
	# left alone. Both halves matter: a netcfgd that reset everything would
	# satisfy the first check and fail nothing else.
	write_config <<'CONF'
device veth0 {
	qdisc = "fq_codel"
}
interface veth0 {
	config = "10.7.0.1/24"
}
CONF
	apply "asking for fq_codel again"
	check "netcfgd sets it" "$(qdisc_of veth0)" "fq_codel"
	check "and stamps its own handle on it" \
		"$("$tc" qdisc show dev veth0 | grep -c ' 6e: root')" "1"

	rm -f "$work/run/owned.json"
	write_config <<'CONF'
interface veth0 {
	config = "10.7.0.1/24"
}
CONF
	apply "dropping the qdisc with no record of having set it"
	check "netcfgd still resets the one wearing its handle" \
		"$(qdisc_of veth0)" "noqueue"

	waited=0
	while :; do
		"$tc" qdisc replace dev veth0 root cake bandwidth 30mbit
		sleep 0.3
		[ "$(qdisc_of veth0)" = "cake" ] && break
		waited=$((waited + 1))
		if [ "$waited" -gt 20 ]; then
			echo "FAIL could not put a foreign qdisc in place to test with"
			failures=$((failures + 1))
			break
		fi
	done
	rm -f "$work/run/owned.json"
	apply "an apply with no record and somebody else's qdisc in place"
	check "and still leaves a qdisc that does not wear it" \
		"$(qdisc_of veth0)" "cake"
else
	echo "note: no tc(8); the foreign-qdisc check did not run"
fi

# AN HTB TREE (10.1008): classes under the link's rate, a default, and a
# firewall rule choosing a class -- read back by tc rather than by netcfgd,
# and proved by where packets were counted. veth1 up, since a link without
# carrier is put on `noop` by the kernel and counts nothing.
if [ -n "$tc" ] && [ -n "$nft" ]; then
	ip link set veth1 up
	write_config <<'CONF'
device veth0 {
	veth   { peer = "veth1" }
	qdisc {
		kind      = "htb"
		bandwidth = "100mbit"
		default   = "bulk"
		class "voice" { rate = "5mbit"; ceil = "20mbit"; priority = 0 }
		class "web"   { rate = "40mbit"; priority = 1 }
		class "bulk"  { rate = "10mbit"; ceil = "50mbit"; priority = 7; queue = "fq" }
		class "video" { rate = "20mbit"; parent = "web" }
	}
}
interface veth0 {
	config = "10.7.0.1/24"
}
firewall {
	output {
		policy = "accept"
		accept "voice" { protocol = "udp"; port = 9999; set_class = "veth0:voice" }
	}
}
CONF
	apply "an htb tree"
	check "the root is htb" "$(qdisc_of veth0)" "htb"
	"$tc" class show dev veth0 > "$work/classes" 2>&1
	"$tc" qdisc show dev veth0 > "$work/qdiscs" 2>&1
	# Sorted by name: bulk 10, video 11, voice 12, web 13.
	check "the root class carries the link's rate" \
		"$(grep -c 'class htb 6e:1 root rate 100Mbit ceil 100Mbit' "$work/classes" || true)" "1"
	check "a class is under the root with its rate, ceiling and priority" \
		"$(grep -c 'class htb 6e:12 parent 6e:1 leaf [0-9a-f]*: prio 0 rate 5Mbit ceil 20Mbit' "$work/classes" || true)" "1"
	check "a class is under the class it names, with the ceiling over it" \
		"$(grep -c 'class htb 6e:11 parent 6e:13 leaf [0-9a-f]*: prio 0 rate 20Mbit ceil 100Mbit' "$work/classes" || true)" "1"
	check "a class with classes under it has no queue of its own" \
		"$(grep -c 'class htb 6e:13 parent 6e:1 rate 40Mbit' "$work/classes" || true)" "1"
	check "the default is the class named" \
		"$(grep -c 'qdisc htb 6e: root .*default 0x10' "$work/qdiscs" || true)" "1"
	check "and a leaf queues with the scheduler named" \
		"$(grep -c 'qdisc fq [0-9a-f]*: parent 6e:10 ' "$work/qdiscs" || true)" "1"
	"$nft" list ruleset > "$work/listed" 2>&1 || true
	check "the rule chooses the class as nft writes it" \
		"$(grep -c 'udp dport 9999 meta priority set 6e:12' "$work/listed" || true)" "1"
	plan=$("$ncfg" plan 2>&1)
	check "and the next plan has nothing to do with either" \
		"$(printf '%s' "$plan" | head -1)" "nothing to do"
	# Another rate under the same class is planned back.
	"$tc" class change dev veth0 parent 6e:1 classid 6e:12 htb rate 6mbit ceil 20mbit prio 0
	plan=$("$ncfg" plan 2>&1)
	check "another rate under a class is planned back" \
		"$(printf '%s' "$plan" | grep -c 'qdisc\.set' || true)" "1"
	apply "putting the tree back"
	# Another class under the same rule is planned back too. The daemon puts such
	# a rule back by itself, now and then before `plan` has looked: tried again.
	n=0
	while :; do
		handle=$("$nft" -a list chain inet netcfgd output | sed -n 's/.*udp dport 9999 meta priority set 6e:12 .*# handle \([0-9]*\).*/\1/p')
		comment=$("$nft" list chain inet netcfgd output | sed -n 's/.*udp dport 9999 .*comment "\([^"]*\)".*/\1/p')
		"$nft" replace rule inet netcfgd output handle "$handle" udp dport 9999 meta priority set 6e:10 counter accept comment "\"$comment\"" || true
		plan=$("$ncfg" plan 2>&1)
		n=$((n + 1))
		case "$plan" in *nftables.replace*) break ;; esac
		[ "$n" -lt 8 ] || break
	done
	check "another class under the same rule is planned back" \
		"$(printf '%s' "$plan" | grep -c 'nftables\.replace' || true)" "1"
	apply "putting the rule back"
	# Where the packets went: twenty to the port the rule names land in its
	# class, twenty to another port in the default.
	ip neigh replace 10.7.0.99 lladdr 02:00:00:00:00:99 dev veth0 nud permanent
	sent_in() { # $1 the class's minor
		"$tc" -s class show dev veth0 classid "6e:$1" | sed -n 's/.*Sent [0-9]* bytes \([0-9]*\) pkt.*/\1/p'
	}
	send() { # $1 the port
		python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(20):
    s.sendto(b"x" * 100, ("10.7.0.99", int(sys.argv[1])))
' "$1"
	}
	voice_before=$(sent_in 12)
	bulk_before=$(sent_in 10)
	send 9999
	send 9998
	sleep 0.5
	n=0 # a loaded machine sends them later
	until [ "$(( $(sent_in 10) - bulk_before ))" -ge 20 ] || [ "$n" -ge 40 ]; do
		sleep 0.25
		n=$((n + 1))
	done
	check "packets the rule matches are queued in its class" \
		"$(( $(sent_in 12) - voice_before ))" "20"
	check "and the rest in the default" "$(( $(sent_in 10) - bulk_before ))" "20"
else
	echo "note: no tc(8) or nft(8); the htb section did not run"
fi

echo
if [ "$failures" -eq 0 ]; then
	echo "qdisc.sh: all checks passed"
else
	echo "qdisc.sh: $failures failed"
	exit 1
fi
