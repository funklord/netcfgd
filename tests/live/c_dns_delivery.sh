#!/bin/sh
# What each DNS mode delivers, to the byte.
#
#     unshare -rmn sh tests/live/c_dns_delivery.sh
#
# **`-rmn` and not `-rn`**: this needs a mount namespace as well as a network
# one, and that is the whole safety argument. A resolver delivery writes the
# file that decides whether the machine can resolve a name, and a test for the
# defect that sends it to the wrong place must not be able to cause it. So
# `/etc/resolv.conf` is bind-mounted over a sentinel before anything runs, and
# the sentinel is checked afterwards -- if the mount did not take, the script
# says so and stops rather than proceeding unprotected.
#
# That is not a hypothetical. This port honoured none of `NCFG_RESOLV_CONF`,
# `NCFG_DNSMASQ_CONF` or `NCFG_UNBOUND_CONF` -- the three variables whose whole
# purpose is keeping a test off those files -- and writing the probe that found
# it came within one working directory of rewriting this machine's
# (doc/journal.md 10.277, 10.280).
#
# THE TWO FORWARDERS ARE HANDLED DIFFERENTLY, AND THE REASON IS HONEST
#   `/etc/dnsmasq.d` and `/etc/unbound/unbound.conf.d` cannot be bind-mounted
#   over on a machine that does not have them, and creating them would be this
#   script changing the host to test itself. So instead it **checks that they
#   are absent** and runs those two cases only then: a regression that ignored
#   the environment variable would find no directory and refuse, which is
#   harmless. Where a machine does have them, those two cases are skipped and
#   say so. A check that cannot be made safely is not made.
#
# WHAT IS CHECKED
#   Every mode that produces something a third party reads: the file for
#   `write_resolv_conf`, the drop-in for `dnsmasq` and `unbound`, and the
#   arguments and standard input handed to `resolvconf` and `openresolv`. The
#   last two are a fake on `PATH` that records what it was given, which is the
#   only way to see a delivery whose other end is somebody else's program.
#
#   Until 0317 each record was compared against the Rust's for the same
#   document. The records below are the C's on the day the Rust was retired,
#   when that comparison passed -- so each is what two implementations written
#   apart delivered alike. They are whole records rather than the lines that
#   looked interesting, for the reason `delivered` gives.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "c_dns_delivery.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "c_dns_delivery.sh: skipping: $1"
	exit 0
}

[ -x "$repo/c/ncfg" ] || skip "the C ncfg is not built (make -C c)"
# **Runnable, not merely present.** `[ -x ]` answers "is there an executable
# file", which is not "can this machine run it" -- and the two differ wherever
# the libc the binary was linked against is not the one installed. Measured on
# Alpine 2026-10-23: this tree's glibc `ncfg` is `-x` there, and running it gets
# `not found` from the shell, because the ELF interpreter it names is absent.
# So the skip never fired, and a comparison binary that could not run reported
# as a missing file several checks later.
"$repo/c/ncfg" --version >/dev/null 2>&1 || skip "the C ncfg will not run here (a glibc build on musl)"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-c-dns.XXXXXX")
cleanup() { rm -rf "$work"; }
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

# ------------------------------------------------------- the guard, first

# The sentinel goes under the real `/etc/resolv.conf`, and nothing else in this
# script runs until that is confirmed. A bind mount that silently did not take
# would leave every case below writing the host's file.
sentinel='# SENTINEL: tests/live/c_dns_delivery.sh. If you are reading this in
# /etc/resolv.conf then a bind mount did not take and the guard failed.'
printf '%s\n' "$sentinel" > "$work/sentinel"
if ! mount --bind "$work/sentinel" /etc/resolv.conf 2>/dev/null; then
	skip "cannot bind-mount over /etc/resolv.conf (run under unshare -rmn)"
fi
if [ "$(head -1 /etc/resolv.conf)" != "# SENTINEL: tests/live/c_dns_delivery.sh. If you are reading this in" ]; then
	echo "FAIL the bind mount over /etc/resolv.conf did not take; refusing to continue" >&2
	exit 1
fi
echo "ok   the machine's own resolv.conf is behind a bind mount"
# The loopback up, as on any machine: in a fresh namespace it is down, and
# netcfgd would raise it (10.988) in the middle of the plans compared below.
ip link set lo up

# And the two directories the forwarders default into. Absent is what makes
# those cases safe to run at all.
forwarders_safe=yes
for dir in /etc/dnsmasq.d /etc/unbound/unbound.conf.d; do
	if [ -d "$dir" ]; then
		forwarders_safe=no
	fi
done
if [ "$forwarders_safe" = yes ]; then
	echo "ok   neither forwarder directory exists, so a regression there would refuse"
else
	echo "ok   a forwarder directory exists on this machine; those cases are skipped"
fi

# ---------------------------------------------------------------- the fake

# `resolvconf`, `openresolv` and an `exec` script all end in somebody else's
# program. This is that program: it records its arguments and what it was given
# on standard input, which is the whole of what a delivery hands over.
mkdir -p "$work/bin"
cat > "$work/bin/resolvconf" <<'FAKE'
#!/bin/sh
printf 'argv:'
for one in "$@"; do printf ' %s' "$one"; done
printf '\n'
printf 'stdin: '
cat
printf '\n'
FAKE
chmod 0755 "$work/bin/resolvconf"
cp "$work/bin/resolvconf" "$work/bin/handover"
PATH="$work/bin:$PATH"
export PATH

# ----------------------------------------------------------------- the check

# One mode and what it delivered. The recorded output goes to one file so that
# a delivery which runs a helper and one which writes a file are read the same
# way.
delivered() {
	which="$1"
	binary="$2"
	mode="$3"
	tree="$work/$which"
	rm -rf "$tree"
	mkdir -p "$tree/etc" "$tree/run"
	# **Before, not after.** Every mode runs against the same namespace, so
	# each has to find the machine the first one found. Removing the device
	# afterwards left a run planning nothing to create, and every case failed
	# on the difference between `link.create` and its absence.
	ip link del f0 2>/dev/null || true
	cat > "$tree/etc/netcfgd.conf" <<CONF
global {
	dns_mode = "$mode"
$4
}
device f0 { kind = "dummy" }
interface f0 {
	config     = "10.9.130.1/24"
	dns        = ["10.9.130.53", "2001:db8:130::53"]
	dns_search = ["corp.example", "lab.example"]
}
CONF
	NCFG_CONFIG_DIR="$tree/etc" NCFG_RUN_DIR="$tree/run" \
		NCFG_RESOLV_CONF="$tree/resolv.conf" \
		NCFG_DNSMASQ_CONF="$tree/dnsmasq.conf" \
		NCFG_UNBOUND_CONF="$tree/unbound.conf" \
		timeout 60 "$binary" apply > "$tree/apply.out" 2>&1 || true
	# **The whole of what the apply said**, rather than the lines this script
	# thought were interesting. A grep for `dns.apply` and `argv:` was the
	# first version, and it turned a configuration both implementations
	# *refused* into two identical records of nothing -- a vacuous pass that a
	# length floor was too generous to catch. What a delivery does is visible
	# in its output or it is not visible at all; the helper writes to the same
	# stream, which is `deliver.c`'s arrangement and is why this works.
	{
		echo "== what the apply said"
		cat "$tree/apply.out"
		for file in resolv.conf dnsmasq.conf unbound.conf; do
			if [ -f "$tree/$file" ]; then
				echo "== $file"
				cat "$tree/$file"
			fi
		done
	} > "$tree/delivered" 2>&1
	# Trailing blanks dropped: the fake prints `stdin: ` before an empty
	# input, and the expected records below carry no trailing whitespace.
	sed -e "s|$tree|<tree>|g" -e 's/[[:space:]]*$//' "$tree/delivered"
}

# The record a mode must deliver is read from standard input.
expect() {
	what="$1"
	mode="$2"
	wanted=$(cat)
	said=$(delivered c "$repo/c/ncfg" "$mode" "")
	check "$what" "$said" "$wanted"
}

expect "\`none\` delivers nothing" "none" <<'DELIVERED'
== what the apply said
ok   link.create f0  kind: dummy (was <absent>)
ok   link.up f0  enabled: true (was false)
ok   addr.add f0  addressing[0]: 10.9.130.1/24 (was <absent>)
ok   dns.apply f0  dns: none (was <absent>)
DELIVERED
expect "\`write_resolv_conf\` writes the file" "write_resolv_conf" <<'DELIVERED'
== what the apply said
ok   link.create f0  kind: dummy (was <absent>)
ok   link.up f0  enabled: true (was false)
ok   addr.add f0  addressing[0]: 10.9.130.1/24 (was <absent>)
ok   dns.apply  dns: write_resolv_conf (was <absent>)
ok   dns.apply f0  dns: write_resolv_conf (was <absent>)
== resolv.conf
# Generated by netcfgd. Edits will be overwritten.
search corp.example lab.example
nameserver 10.9.130.53
nameserver 2001:db8:130::53
DELIVERED
for mode in resolvconf openresolv; do
	expect "\`$mode\` is handed its arguments and input" "$mode" <<DELIVERED
== what the apply said
argv: -a lo.netcfgd
stdin:
argv: -a f0.netcfgd
stdin: search corp.example lab.example
nameserver 10.9.130.53
nameserver 2001:db8:130::53

argv: -a lo.netcfgd
stdin:
argv: -a f0.netcfgd
stdin: search corp.example lab.example
nameserver 10.9.130.53
nameserver 2001:db8:130::53

ok   link.create f0  kind: dummy (was <absent>)
ok   link.up f0  enabled: true (was false)
ok   addr.add f0  addressing[0]: 10.9.130.1/24 (was <absent>)
ok   dns.apply  dns: $mode (was <absent>)
ok   dns.apply f0  dns: $mode (was <absent>)
DELIVERED
done
# **`exec` is refused, deliberately.** The mode exists in the model and the
# configuration language has no way to write the command it would run, so
# accepting the word would compile a mode with nothing to run --
# `lower_global.c` says so where it refuses it. The refusal is checked as a
# prefix: the line below is the Rust's, and the C folds the diagnostic's help
# onto the same line where the Rust printed a `help:` continuation (0263).
refusal_of() {
	tree="$work/$1"
	rm -rf "$tree"
	mkdir -p "$tree/etc" "$tree/run"
	printf 'global {\n\tdns_mode = "exec"\n}\n' > "$tree/etc/netcfgd.conf"
	NCFG_CONFIG_DIR="$tree/etc" NCFG_RUN_DIR="$tree/run" \
		NCFG_RESOLV_CONF="$tree/resolv.conf" \
		timeout 60 "$2" apply 2>&1 | grep -m1 '^ncfg: ' | sed "s|$tree|<tree>|g"
}
c_refusal=$(refusal_of c "$repo/c/ncfg")
case "$c_refusal" in
'ncfg: <tree>/etc/netcfgd.conf:2:13: unknown dns mode `exec`'*)
	echo "ok   \`exec\` is refused, where it was written"
	;;
*)
	echo "FAIL \`exec\` is not refused as it was"
	echo "       said: $c_refusal"
	failures=$((failures + 1))
	;;
esac

if [ "$forwarders_safe" = yes ]; then
	expect "\`dnsmasq\` gets its drop-in" "dnsmasq" <<'DELIVERED'
== what the apply said
ok   link.create f0  kind: dummy (was <absent>)
ok   link.up f0  enabled: true (was false)
ok   addr.add f0  addressing[0]: 10.9.130.1/24 (was <absent>)
ok   dns.apply  dns: dnsmasq (was <absent>)
ok   dns.apply f0  dns: dnsmasq (was <absent>)
== dnsmasq.conf
# Generated by netcfgd. Edits will be overwritten.

# scope: globals

# scope: f0
server=10.9.130.53
server=2001:db8:130::53
domain=corp.example
domain=lab.example
DELIVERED
	expect "\`unbound\` gets its drop-in" "unbound" <<'DELIVERED'
== what the apply said
ok   link.create f0  kind: dummy (was <absent>)
ok   link.up f0  enabled: true (was false)
ok   addr.add f0  addressing[0]: 10.9.130.1/24 (was <absent>)
ok   dns.apply  dns: unbound (was <absent>)
ok   dns.apply f0  dns: unbound (was <absent>)
== unbound.conf
# Generated by netcfgd. Edits will be overwritten.

# scope: globals
forward-zone:
	name: "."

# scope: f0
forward-zone:
	name: "."
	forward-addr: 10.9.130.53
	forward-addr: 2001:db8:130::53
DELIVERED
fi

# ------------------------------------------------------- the guard, again

# The strongest thing this script can say, and the reason it is worth saying:
# nothing above reached the file the machine resolves names through.
check "and the machine's resolv.conf was never written" \
	"$(head -1 "$work/sentinel")" \
	"# SENTINEL: tests/live/c_dns_delivery.sh. If you are reading this in"

if [ "$failures" -eq 0 ]; then
	echo "c_dns_delivery.sh: all checks passed"
else
	echo "c_dns_delivery.sh: $failures check(s) failed"
	exit 1
fi
