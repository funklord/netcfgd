#!/bin/sh
# The interface reporting contract, from the side a writer writes.
#
#     unshare -rn sh tests/live/report.sh
#
# Decisions 0044 and 0045 put modem support in a helper that netcfgd does not
# start, supervise or speak to: it writes a file, netcfgd reads it. Decision
# 0047 takes the modem's name off that contract, because a tunnel daemon
# reports through it too. The whole interface is `doc/interface-report.md`.
#
# So this test *is* a writer, in the sense that matters. It writes the file the
# way the document tells somebody to write it -- a shell script wrapped around
# what the far end said, which is exactly what a `umbim` or `mbimcli` helper is
# -- and then asks netcfgd what it saw. If this script has to do anything the
# document does not describe, the document is wrong.
#
# There is no modem here and there does not need to be one. netcfgd's half of
# the contract is reading a file, and that is the half being checked.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
export build

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "report.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "report.sh: skipping: $1"
	exit 0
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
command -v python3 >/dev/null 2>&1 || skip "no python3"
[ -x "$build/ncfg" ] || skip "ncfg is not built"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-report.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
# Somewhere other than the real one, so a suite run on a workstation does
# not rewrite the resolver of the machine running it.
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

# A stand-in for the modem's interface. netcfgd does not care what kind of
# device it is -- the report is keyed on the name, and a real one would be a
# `wwan0` from `cdc_mbim`.
ip link add wwan0 type dummy
ip link set wwan0 up
write_config() {
	cat > "$work/etc/netcfgd.conf" <<CONF
${2:-}
device wwan0 {
	kind   = "dummy"
}
interface wwan0 {
	config = "$1"
}
CONF
}
write_config null

# The directory the contract names. A writer creates it; netcfgd does not,
# because netcfgd is not the one reporting.
mkdir -p "$work/run/reported"

report() {
	# Atomically, as the document tells a writer to: netcfgd may read at any
	# moment and a half-written file is a file it will believe.
	cat > "$work/run/reported/.wwan0.tmp"
	mv "$work/run/reported/.wwan0.tmp" "$work/run/reported/wwan0"
}

seen() {
	"$ncfg" status --json 2>/dev/null | python3 -c '
import json,sys
observed = json.load(sys.stdin)
found = [m for m in observed.get("reports", []) if m["interface"] == "wwan0"]
if not found:
    print("no report")
else:
    m = found[0]
    print(" ".join(m["addresses"] + m["gateways"] + m["nameservers"]) or "empty")
'
}

# ----------------------------------------------------- nothing reported yet

check "a machine with nothing reporting shows no report" "$(seen)" "no report"

# ------------------------------------------------- the documented example

# Verbatim from doc/interface-report.md. If this stops matching the document, one
# of the two is wrong and it is not the document.
report <<'EOF'
# wwan0, connected 2026-07-31T14:02:11Z via three.co.uk
address=10.64.1.23/30
gateway=10.64.1.24
dns=8.8.8.8
dns=2001:4860:4860::8888
EOF
check "the documented example is read as the document describes" "$(seen)" \
	"10.64.1.23/30 10.64.1.24 8.8.8.8 2001:4860:4860::8888"

# ------------------------------------ a staging file is not a report

# The contract tells a writer to build the file in this directory and
# `rename(2)` it over the target, so a half-written one is present in here for a
# moment on every write. Until 0113 netcfgd read that file as a report for an
# interface named after it -- and this script's own `report` helper had been
# staging under a leading dot all along while netcfgd's *generated* writers
# staged at `<report>.tmp`, so the product created the artefact its own reader
# misread and nothing here could see it.
#
# Left in place rather than renamed, which is what makes it a test: it stands in
# for the instant between the write and the rename.
printf 'address=203.0.113.7/32\ndns=203.0.113.53\nadd' \
	> "$work/run/reported/.wwan1.tmp"
staged_seen() {
	"$ncfg" status --json 2>/dev/null | python3 -c '
import json, sys
reports = json.load(sys.stdin).get("reports", [])
print(len([r for r in reports if r["interface"].startswith(".")]))
'
}
check "a writer's staging file is not read as an interface" "$(staged_seen)" "0"
rm -f "$work/run/reported/.wwan1.tmp"

# The text output says it was *reported*, not applied, which is the true state:
# netcfgd has no addressing source for this yet. An operator who could not tell
# those apart would have no way to know which half was broken.
"$ncfg" status > "$work/status.txt" 2>&1 || true
check "and the text output does not claim it was applied" \
	"$(grep -c 'reported, not applied' "$work/status.txt" || true)" "3"
# Really not applied: the interface has no address on it.
check "the interface really does not carry the address" \
	"$(ip -4 addr show wwan0 | grep -c '10.64.1.23' || true)" "0"

# ------------------------------------- a helper that knows more than netcfgd

# The contract promises unknown keys are ignored, so a helper can report things
# a later netcfgd will use without waiting for it. A reader that refused here
# would break every helper the day it learned a new field.
report <<'EOF'
operator=three.co.uk
mtu=1428
signal=-71
address=10.64.1.23/30
EOF
check "a helper may report more than netcfgd understands" "$(seen)" "10.64.1.23/30"

# --------------------------------------------------- the bearer going down

# Truncated rather than removed, which is what the document asks a running
# helper to do: it distinguishes "connected to nothing" from "nobody is
# watching this modem".
report < /dev/null
check "an empty report is a bearer that is down, and says so" "$(seen)" "empty"

rm -f "$work/run/reported/wwan0"
check "and a removed report is nobody watching" "$(seen)" "no report"

# ------------------------------------ and now the source that consumes it

# `config = "reported"` is the document saying where this interface's addresses
# come from. The helper still does not install anything -- netcfgd does, from
# what the helper reported, with its own tag. That is the whole point of the
# split: one writer.
# A host that manages its resolver, so the reported nameservers have somewhere
# to go. Without this netcfgd manages no DNS and a modem appearing is not a
# reason for it to start.
write_config reported 'global { dns { dns_mode = "write_resolv_conf" } }'
report <<'EOF'
address=10.64.1.23/30
gateway=10.64.1.24
dns=8.8.8.8
EOF
"$ncfg" apply > "$work/apply.txt" 2>&1 || true
check "netcfgd installs the address the helper reported" \
	"$(ip -4 addr show wwan0 | grep -c '10.64.1.23/30' || true)" "1"
# Tagged as netcfgd's, which is what lets it be withdrawn again. An address
# nobody owns is one netcfgd will never remove (decision 0002).
check "and tags it as its own" \
	"$("$ncfg" status --json | python3 -c '
import json,sys
o = json.load(sys.stdin)
print([a["ownership"] for a in o["addresses"]
       if a["interface"] == "wwan0" and a["address"] == "10.64.1.23/30"][0])')" "ours"

# The gateway, which is the half that makes the address useful. A cellular
# next hop is routinely outside every address the bearer was given -- a /30 or
# a /32 with the gateway elsewhere is the ordinary shape -- so this only works
# because the route is onlink, and a real kernel is the only thing that can say
# so. Without it the kernel answers ENETUNREACH and the apply fails.
check "and installs the default route the helper reported" \
	"$(ip -4 route show default | grep -c 'via 10.64.1.24 dev wwan0' || true)" "1"

# And the resolver. Decision 0006 rule 4 says a source contributes nameservers
# and they merge; until the modem there was no source that contributed any, so
# this is the first thing to exercise it. The mode is not chosen -- every scope
# in one delivery has to agree about it, so the only value that is not an error
# is the one the host already uses.
check "and delivers the nameserver the helper reported" \
	"$(grep -c '^nameserver 8.8.8.8' "$work/resolv.conf" 2>/dev/null || true)" "1"

# Converged: a second apply does nothing, which is the check that the source
# is not adding an address the teardown then removes on every reconcile.
"$ncfg" plan > "$work/replan.txt" 2>&1 || true
check "and the next plan has nothing to do" \
	"$(grep -cE 'addr\.|route\.|dns\.' "$work/replan.txt" || true)" "0"

# The bearer drops. The helper truncates its report, as the contract asks, and
# the address goes -- rule 7 for this source. Unlike a lease there is no client
# holding it and no backend to restart, so it is netcfgd's to withdraw.
report < /dev/null
"$ncfg" apply > "$work/down.txt" 2>&1 || true
check "and withdraws it when the bearer goes down" \
	"$(ip -4 addr show wwan0 | grep -c '10.64.1.23/30' || true)" "0"
# The route too, and this is the one that matters more: a default route down a
# modem that is gone black-holes traffic another interface would have carried.
check "and takes the default route with it" \
	"$(ip -4 route show default | grep -c 'dev wwan0' || true)" "0"

# ------------------------------------------------------------ both families

# A dual-stack bearer, and the check is the *second* plan rather than the first.
#
# The kernel reports a default route of either family with no destination at
# all, and netcfgd renders that as the word `default`. A v6 default spelled
# `::/0` on the desired side therefore matches nothing observed, so every
# reconcile added `::/0` and deleted `default`, forever, with both halves
# succeeding and nothing to see unless somebody ran `ncfg plan` twice.
#
# The fixture harness cannot catch this: its executor copies the destination it
# was handed into the observation, so both sides say `::/0` and agree. Only a
# real kernel normalises, which is why this check lives here.
write_config reported
report <<'EOF'
address=10.64.1.23/30
address=fd00:1::2/64
gateway=10.64.1.24
gateway=fd00:1::1
EOF
"$ncfg" apply > "$work/dual.txt" 2>&1 || true
check "a reported v6 gateway becomes a default route the kernel took" \
	"$(ip -6 route show default | grep -c 'via fd00:1::1 dev wwan0' || true)" "1"
"$ncfg" plan > "$work/dual-replan.txt" 2>&1 || true
check "and the second plan has nothing to do, in both families" \
	"$(grep -cE 'route\.' "$work/dual-replan.txt" || true)" "0"
report < /dev/null
"$ncfg" apply > /dev/null 2>&1 || true

# ------------------------------------------------------- routes, not just one

# What a VPN server pushes and a bearer normally does not: a handful of routes
# rather than a way off the link. Decision 0047 makes these netcfgd's to
# install, so that they carry a metric that composes with `preference` instead
# of whatever the far end chose.
#
# `preference` is set here because it is the whole reason netcfgd took the
# routes rather than leaving them with the daemon, and a metric the kernel did
# not accept would make the taking pointless.
cat > "$work/etc/netcfgd.conf" <<'CONF'
device wwan0 {
	kind       = "dummy"
}
interface wwan0 {
	config     = "reported"
	preference = 700
}
CONF
report <<'EOF'
address=10.8.0.2/24
route=10.0.0.0/8 via 10.8.0.1
route=192.168.44.0/24
route=default via 10.8.0.1
EOF
"$ncfg" apply > "$work/routes.txt" 2>&1 || true
check "a reported route with a next hop is installed" \
	"$(ip -4 route show 10.0.0.0/8 | grep -c 'via 10.8.0.1 dev wwan0' || true)" "1"
# No `via`, so no `onlink` either -- it means nothing without a gateway, and
# the kernel is what says whether netcfgd got that right.
check "and one without a next hop is a device route" \
	"$(ip -4 route show 192.168.44.0/24 | grep -c 'dev wwan0' || true)" "1"
check "with the interface's preference as its metric, not the far end's" \
	"$(ip -4 route show 10.0.0.0/8 | grep -c 'metric 700' || true)" "1"
# `default via` in a route line means what `gateway=` means, and both have to
# survive the kernel's one-word spelling of a default route.
check "and a reported default route is one the kernel took" \
	"$(ip -4 route show default | grep -c 'via 10.8.0.1 dev wwan0' || true)" "1"
"$ncfg" plan > "$work/routes-replan.txt" 2>&1 || true
check "and the next plan has nothing to do" \
	"$(grep -cE 'route\.' "$work/routes-replan.txt" || true)" "0"

# The tunnel drops. Rule 7 for routes: what netcfgd installed on the strength
# of a report goes when the report stops saying it.
report <<'EOF'
address=10.8.0.2/24
EOF
"$ncfg" apply > "$work/routes-down.txt" 2>&1 || true
check "and they go when the report stops naming them" \
	"$(ip -4 route show | grep -cE '10\.0\.0\.0/8|192\.168\.44\.0/24' || true)" "0"
report < /dev/null
"$ncfg" apply > /dev/null 2>&1 || true

# ----------------------------------- the neighbouring case this refactor fixed

# Not about modems, and here because this is where a redirected resolv.conf is
# already set up. `dns = "9.9.9.9"` on an interface compiles to a policy whose
# mode is `none` -- the line says nothing about delivery -- and the executor
# used to drop such a scope while the plan happily reported applying it. An
# operator wrote a nameserver down and netcfgd silently ignored it.
#
# Only a delivery can catch this. A check on the plan sees the server either
# way, because the plan carried it all along.
report < /dev/null
cat > "$work/etc/netcfgd.conf" <<'CONF'
global { dns { dns_mode = "write_resolv_conf" } }
device wwan0 {
	kind   = "dummy"
}
interface wwan0 {
	config = "10.9.9.1/24"
	dns    = "9.9.9.9"
}
CONF
"$ncfg" apply > "$work/plaindns.txt" 2>&1 || true
check "a nameserver written on an interface reaches the resolver" \
	"$(grep -c '^nameserver 9.9.9.9' "$work/resolv.conf" 2>/dev/null || true)" "1"

echo
if [ "$failures" -eq 0 ]; then
	echo "report.sh: all checks passed"
else
	echo "report.sh: $failures check(s) failed"
	exit 1
fi
