#!/bin/sh
# Layer one's firewall, written to a real kernel and read back by nft.
#
#     unshare -rn sh tests/live/firewall.sh
#
# doc/journal.md 10.592 slice 2. `ncfg_nft_build_replace` writes the three filter
# chains and every rule expression layer one has, and the only honest proof of
# those bytes is a kernel taking them and a reader that is not netcfgd listing
# them back. A user and network namespace can hold an nftables table -- measured
# -- so this needs no root, and `nft` is the reader.
#
# HOW IT STOPS: a fixed list of steps, each a bounded command; the namespace is
# the process's, so the table goes with it.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
PATH="$PATH:/usr/sbin:/sbin"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "firewall.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "firewall.sh: skipping: $1"
	exit 0
}

probe="$build/examples/live_firewall"
[ -x "$probe" ] || skip "examples/live_firewall is not built (make -C c examples)"
command -v nft >/dev/null 2>&1 || skip "no nft(8) to read the ruleset back with"
nft list tables >/dev/null 2>&1 || skip "this namespace cannot use nftables"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-firewall.XXXXXX")
daemon_pid=""
trap '[ -n "$daemon_pid" ] && kill "$daemon_pid" 2>/dev/null; rm -rf "$work"' EXIT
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
# Every verdict rule carries a counter (10.901), whose numbers are whatever
# the namespace's own traffic made them, so the listing is read with them
# taken out: `counter accept`.
has() { # $1 what, $2 fixed text the listing must hold
	check "$1" "$(sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/' "$work/listed" |
		grep -cF -- "$2" || true)" "1"
}

cat > "$work/netcfgd.conf" <<'CONF'
firewall {
	input {
		policy = "drop"
		accept "established" { state = ["established", "related"] }
		accept "ssh" { protocol = "tcp"; port = 22; from = ["192.168.7.9/16"] }
		accept "v6ping" { protocol = "icmpv6" }
		drop "strangers" { mac = ["de:ad:be:*"] }
		drop "one-station" { mac = ["02:00:00:00:01:00"] }
		reject "one" { from = ["2001:DB8::1"]; interface = "eth0" }
	}
	forward {
		policy = "drop"
		drop "guest-lan" { interface = "guest0"; out_interface = "lan0" }
	}
	output {
		policy = "accept"
		drop "smtp-out" { protocol = "tcp"; port = 25; to = ["198.51.100.0/24"]; interface = "wan0" }
	}
}
CONF

"$probe" "$work" > "$work/sent" 2>&1 || true
check "the kernel takes the transaction" "$(cat "$work/sent")" ""
nft list ruleset > "$work/listed" 2>&1 || true

has "the input chain is a filter chain at its hook, with the document's policy" \
	"type filter hook input priority filter; policy drop;"
has "and so is forward" "type filter hook forward priority filter; policy drop;"
# 0302: a forwarded packet is matched by both ends, which is what keeps a
# guest network off the LAN while it still reaches the uplink.
has "in forward, the arriving and the leaving interface both" \
	'iifname "guest0" oifname "lan0" counter drop comment "name=guest-lan sha256='
has "and output" "type filter hook output priority filter; policy accept;"
has "a state set reads back as nft writes one" \
	'ct state established,related counter accept comment "name=established sha256='
has "a protocol, a port and a CIDR read back as written" \
	'tcp dport 22 ip saddr 192.168.0.0/16 counter accept comment "name=ssh sha256='
has "icmpv6 is the protocol nft calls ipv6-icmp" \
	'meta l4proto ipv6-icmp counter accept comment "name=v6ping sha256='
has "a station prefix is a mask nftables applies itself" \
	'ether saddr & ff:ff:ff:00:00:00 == de:ad:be:00:00:00 counter drop comment "name=strangers'
has "an exact station is an exact comparison" \
	'ether saddr 02:00:00:00:01:00 counter drop comment "name=one-station'
has "an IPv6 address, an arriving interface and a reject" \
	'ip6 saddr 2001:db8::1 iifname "eth0" counter reject comment "name=one sha256='
has "in output, the interface is the leaving one and the address the destination" \
	'tcp dport 25 ip daddr 198.51.100.0/24 oifname "wan0" counter drop comment "name=smtp-out'
check "nothing is written outside netcfgd's table" \
	"$(grep -c '^table ' "$work/listed" || true)" "1"

# The decoder (0295 A, 10.592 slice 2c): each kernel rule read back, and the
# digest recomputed from what was read. For a rule written with one value per
# match, agreeing digests say the reader and the writer agree.
"$probe" --read > "$work/read" 2>&1 || true
read_has() { # $1 what, $2 fixed text a decoded line must hold
	check "$1" "$(grep -cF -- "$2" "$work/read" || true)" "1"
}
read_has "a state set is read back" \
	"input established accept protocol=0 state=established state=related digest=recomputed"
read_has "a protocol, a port and a CIDR are read back" \
	"input ssh accept protocol=1 port=22 from=192.168.0.0/16 digest=recomputed"
read_has "a station prefix is read back as a prefix" \
	"input strangers drop protocol=0 mac=de:ad:be:* digest=recomputed"
read_has "an exact station as an address" \
	"input one-station drop protocol=0 mac=02:00:00:00:01:00 digest=recomputed"
read_has "an IPv6 source, an interface and a reject" \
	"input one reject protocol=0 from=2001:db8::1 interface=eth0 digest=recomputed"
read_has "and in forward, both interfaces, each to its own field" \
	"forward guest-lan drop protocol=0 interface=guest0 out_interface=lan0 digest=recomputed"
read_has "and in output, the destination and the leaving interface" \
	"output smtp-out drop protocol=1 port=25 to=198.51.100.0/24 interface=wan0 digest=recomputed"
check "every rule the probe wrote is read, and none is refused" \
	"$(grep -c 'digest=recomputed' "$work/read" || true) $(grep -c '^refused' "$work/read" || true)" \
	"8 0"

# A rule somebody added inside netcfgd's table by hand is not netcfgd's as
# written, and the reader says so rather than describing it.
nft add rule inet netcfgd input tcp dport 8080 accept
nft add rule inet netcfgd input limit rate 10/second accept comment '"name=sneaky sha256=0000000000000000"'
"$probe" --read > "$work/read" 2>&1 || true
check "a hand-added rule with no identity is refused, naming why" \
	"$(grep -c '^refused .*no .name=... sha256=.... comment' "$work/read" || true)" "1"
# A `limit` is one netcfgd writes since 0330 -- ten a minute, ahead of a log --
# so this one is refused for its rate rather than for being a limit at all.
check "and one wearing an identity with an expression netcfgd never writes" \
	"$(grep -c '^refused rule .sneaky. has a .limit. netcfgd does not write' "$work/read" || true)" "1"

# A replacement: the table is there, and a smaller ruleset takes its place.
cat > "$work/netcfgd.conf" <<'CONF'
firewall {
	input { policy = "accept" }
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$probe" "$work" --replace > "$work/sent" 2>&1 || true
check "a replacement is taken too" "$(cat "$work/sent")" ""
nft list ruleset > "$work/listed" 2>&1 || true
check "and leaves none of the old rules behind" \
	"$(grep -c 'comment "name=' "$work/listed" || true)" "0"
has "with the new policy in place" "type filter hook input priority filter; policy accept;"

# Several values, and both families, in one rule: one kernel rule per
# combination, each carrying the written rule's name (10.592 slice 2b).
cat > "$work/netcfgd.conf" <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "netbios" { protocol = "udp"; port = [137, 138]; from = ["10.0.0.0/8", "fd00::/8"] }
		drop "pair" { mac = ["02:00:00:00:00:01", "aa:bb:cc:*"] }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$probe" "$work" --replace > "$work/sent" 2>&1 || true
check "a rule with several values is taken" "$(cat "$work/sent")" ""
nft list ruleset > "$work/listed" 2>&1 || true
check "as one kernel rule per port and address" \
	"$(grep -c 'comment "name=netbios sha256=' "$work/listed" || true)" "4"
has "the IPv6 one among them" \
	'udp dport 138 ip6 saddr fd00::/8 counter drop comment "name=netbios'
check "all four with one digest, the written rule's" \
	"$(grep -o 'name=netbios sha256=[0-9a-f]*' "$work/listed" | sort -u | wc -l | tr -d ' ')" "1"
check "and the stations as two" \
	"$(grep -c 'comment "name=pair sha256=' "$work/listed" || true)" "2"

# A schedule (10.663), in local time and held by the kernel in UTC. The zone is
# fixed an hour east so the pieces are known: Monday 08:00-09:30 local is one
# piece, 07:00 to 08:29:59 UTC on Monday; 22:00-07:00 every day is two. nft
# reads the hours back in its own zone, UTC here, and the day as it is held.
cat > "$work/netcfgd.conf" <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "monday" { hours = "08:00-09:30"; days = ["mon"] }
		drop "nightly" { hours = "22:00-07:00" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
TZ=CET-1 "$probe" "$work" --replace > "$work/sent" 2>&1 || true
check "a scheduled rule is taken" "$(cat "$work/sent")" ""
TZ=UTC nft list ruleset > "$work/listed" 2>&1 || true
has "the kernel holds it in UTC, the day matched" \
	'meta hour "07:00"-"08:29:59" meta day "Monday" counter drop comment "name=monday'
check "a window past midnight is two kernel rules, one digest" \
	"$(grep -o 'name=nightly sha256=[0-9a-f]*' "$work/listed" | wc -l | tr -d ' ')" "2"
TZ=CET-1 "$probe" --read > "$work/read" 2>&1 || true
check "and reads back to its piece, recomputing its digest" \
	"$(grep -cF 'input monday drop protocol=0 time=1 25200 30599 digest=recomputed' \
		"$work/read" || true)" "1"
check "none of them refused" "$(grep -c '^refused' "$work/read" || true)" "0"

# The refusals, which must refuse before anything is sent.
cat > "$work/netcfgd.conf" <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "both" { from = ["10.0.0.1"]; to = ["2001:db8::1"] }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$probe" "$work" --replace > "$work/sent" 2>&1 || true
check "a rule matching both address families is refused, not sent" \
	"$(grep -c 'no packet carries' "$work/sent" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
check "and the table it would have replaced is still there" \
	"$(grep -c 'policy accept;' "$work/listed" || true)" "3"

# ------------------------------------------- planned and applied by ncfg

# Slice 3 (10.592): the firewall through the program rather than the probe.
# The table above is cleared first, so this starts from a machine with none.
nft delete table inet netcfgd 2>/dev/null || true
ncfg="$build/ncfg"
[ -x "$ncfg" ] || skip "ncfg is not built"
mkdir -p "$work/etc" "$work/run"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
# A slot's record (0340) where this test can read it, not /var/lib.
export NCFG_SLOT_DIR="$work/slot"
# A fixed zone, so the schedule's pieces do not depend on where this runs.
export TZ=UTC0
write_etc() {
	cat > "$work/etc/netcfgd.conf"
}
write_etc <<'CONF'
host_list "banned" { mac = ["de:ad:be:*", "02:00:00:00:00:09"] }
firewall {
	input {
		policy = "drop"
		accept "established" { state = ["established", "related"] }
		accept "ssh" { protocol = "tcp"; port = 22 }
		drop "strangers" { mac = ["@host_list:banned"] }
	}
	forward {
		policy = "drop"
		drop "bedtime" { hours = "22:00-07:00"; days = ["sun", "mon"] }
	}
	output { policy = "accept" }
}
CONF
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a firewall the machine lacks is planned as one table replacement" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
"$ncfg" apply > "$work/apply" 2>&1 || true
check "and applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the host list's prefix is enforced in the kernel, as a mask" \
	'ether saddr & ff:ff:ff:00:00:00 == de:ad:be:00:00:00 counter drop comment "name=strangers'
has "and its exact station as an address" \
	'ether saddr 02:00:00:00:00:09 counter drop comment "name=strangers'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a second plan has nothing to do, a schedule's pieces among the rules" \
	"$(cat "$work/plan")" "nothing to do"
# The same document five hours west is other pieces: what a summer-time change
# is, and it has to be noticed rather than left an hour out (10.663).
TZ=EST5 "$ncfg" plan > "$work/plan" 2>&1 || true
check "the clock's offset moving is a firewall to replace" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status shows the installed firewall as rules" \
	"$(grep -cE '^    (accept established state established,related|accept ssh protocol tcp port 22|drop strangers mac (de:ad:be:\*|02:00:00:00:00:09)): [0-9]+ packets?, [0-9]+ bytes$' "$work/status" || true)" "4"

# A hand edit inside netcfgd's table is a difference, and is replaced.
nft add rule inet netcfgd input tcp dport 8080 accept
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status names a rule that is not netcfgd's as written" \
	"$(grep -c 'not netcfgd.s as written' "$work/status" || true)" "1"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the plan replaces the table to take it out" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
"$ncfg" apply > /dev/null 2>&1 || true
check "after which the hand-added rule is gone" \
	"$(nft list ruleset | grep -c 'dport 8080' || true)" "0"

# Editing only the host list moves the firewall.
write_etc <<'CONF'
host_list "banned" { mac = ["de:ad:be:*"] }
firewall {
	input {
		policy = "drop"
		accept "established" { state = ["established", "related"] }
		accept "ssh" { protocol = "tcp"; port = 22 }
		drop "strangers" { mac = ["@host_list:banned"] }
	}
	forward { policy = "drop" }
	output { policy = "accept" }
}
CONF
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a host list edit alone is planned" "$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
"$ncfg" apply > /dev/null 2>&1 || true
check "and leaves the station it lost unmatched" \
	"$(nft list ruleset | grep -c '02:00:00:00:00:09' || true)" "0"

# Another table filtering at the same hook is reported before the apply, and
# left alone (0294): nftables is additive and the strictest verdict wins.
nft add table inet neighbour
nft add chain inet neighbour in '{ type filter hook input priority 0; policy accept; }'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a neighbour's filter chain at the input hook is named in the plan" \
	"$(grep -c 'neighbour/in (input)' "$work/plan" || true)" "1"
"$ncfg" apply > /dev/null 2>&1 || true
check "and is not touched" "$(nft list tables | grep -c 'inet neighbour' || true)" "1"
nft delete table inet neighbour

# `log = true` (0330): a rated log rule ahead of the verdict, which the kernel
# takes, the reader reads back, and the next plan finds converged.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "telnet" { protocol = "tcp"; port = 23; log = true }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a logged rule is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the log is rated, prefixed with the rule, and carries no verdict" \
	'tcp dport 23 limit rate 10/minute burst 5 packets log prefix "netcfgd input/telnet: " comment "name=telnet'
has "and the drop follows it" 'tcp dport 23 counter drop comment "name=telnet'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do" "$(cat "$work/plan")" "nothing to do"
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status shows the log's row before the drop's" \
	"$(grep -E '^    (log|drop) telnet' "$work/status" | sed 's/: [0-9]* packets*, [0-9]* bytes$//' |
		tr '\n' ' ')" \
	"    log telnet protocol tcp port 23     drop telnet protocol tcp port 23 "

# A port range (0331): the kernel takes `th dport LOW-HIGH` and the reader
# reads it back, so the next plan converges.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		accept "games" { protocol = "udp"; port = [27015, "6000-6010"] }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a rule with a port range is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the range is one kernel match" 'udp dport 6000-6010 counter accept comment "name=games'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status shows the range" \
	"$(grep -c '^    accept games protocol udp port 6000-6010' "$work/status" || true)" "1"

# ICMP types (0333): the kernel takes `icmpv6 type`, and the plan converges.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		accept "nd" { protocol = "icmpv6"; icmp_type = ["nd-neighbor-solicit", "nd-neighbor-advert"] }
		accept "ping" { protocol = "icmp"; icmp_type = "echo-request" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "rules matching icmp types are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the kernel matches an icmpv6 type" 'icmpv6 type nd-neighbor-solicit counter accept comment "name=nd'
has "and an icmp one" 'icmp type echo-request counter accept comment "name=ping'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
# Each verdict rule counts what it matched, and `ncfg status` says so (10.901):
# three echo requests on loopback are three packets on the `ping` rule.
ip link set lo up
ping -c 3 -i 0.2 -W 1 127.0.0.1 > /dev/null 2>&1 || true
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status counts what a rule matched" \
	"$(grep -cE '^    accept ping protocol icmp type 8: 3 packets, [0-9]+ bytes$' "$work/status" || true)" "1"
check "  and what one did not" \
	"$(grep -cE '^    accept nd protocol icmpv6 type 135: 0 packets, 0 bytes$' "$work/status" || true)" "1"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and a count is not a difference to plan" "$(cat "$work/plan")" "nothing to do"
# Another type under the same identity is a difference the reader sees.
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*name=ping.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*comment "\(name=ping[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" icmp type echo-reply accept comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a type swapped under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# A tcp reject answering with a reset (0332).
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		reject "ident" { protocol = "tcp"; port = 113; reset = true }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a reject with a reset is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the kernel answers with a tcp reset" 'tcp dport 113 counter reject with tcp reset comment "name=ident'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
# The same identity answering with ICMP instead is a difference the reader
# sees, though the comment and its digest are unchanged.
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*name=ident.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*comment "\(name=ident[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" tcp dport 113 reject comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a reset swapped for ICMP under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# What a packet must not be (0345), and interface patterns. The NAS's own
# rule, "nothing for 127/8 but on lo", is one `not_interface`; an address
# exclusion with no address beside it is a kernel rule per family; and what
# the kernel holds is read back the same, so the plan converges -- and still
# does once nft has saved the ruleset and loaded it again.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "martians" { to = "127.0.0.0/8"; not_interface = "lo" }
		accept "lan" { interface = "veth*"; not_interface = ["veth9", "vethx*"] }
		drop "ssh" { protocol = "tcp"; port = 22; not_from = ["10.0.0.5", "fd00::/8"] }
		accept "high" { protocol = "tcp"; port = "1000-9000"; not_port = [2049, "4045-4049"] }
		drop "icmp" { protocol = "icmp"; not_icmp_type = ["echo-request", 0] }
		drop "rest" { not_protocol = ["tcp", "udp"]; not_mac = "aa:bb:cc:*" }
	}
	forward {
		policy = "accept"
		drop "out" { interface = "br0"; not_out_interface = "wg*" }
	}
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "exclusions are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
cp "$work/listed" "${NCFG_EXCLUSION_LISTING:-/dev/null}" 2>/dev/null || true
has "the martians rule is nft's own iifname !=" \
	'ip daddr 127.0.0.0/8 iifname != "lo" counter drop comment "name=martians'
has "an interface pattern and excluded ones" \
	'iifname "veth*" iifname != "veth9" iifname != "vethx*" counter accept comment "name=lan'
has "an excluded IPv4 source in the IPv4 rule" \
	'tcp dport 22 ip saddr != 10.0.0.5 counter drop comment "name=ssh'
has "and the excluded IPv6 network in the IPv6 one" \
	'tcp dport 22 ip6 saddr != fd00::/8 counter drop comment "name=ssh'
has "an excluded port and range inside a range" \
	'tcp dport 1000-9000 tcp dport != 2049 tcp dport != 4045-4049 counter accept comment "name=high'
has "excluded ICMP types" \
	'icmp type != echo-request icmp type != echo-reply counter drop comment "name=icmp'
has "excluded protocols and a station prefix" \
	'meta l4proto != tcp meta l4proto != udp ether saddr & ff:ff:ff:00:00:00 != aa:bb:cc:00:00:00 counter drop comment "name=rest'
has "an excluded leaving interface pattern" \
	'iifname "br0" oifname != "wg*" counter drop comment "name=out'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
nft list ruleset > "$work/saved" 2>&1 || true
nft flush ruleset && nft -f "$work/saved" > "$work/load" 2>&1 || true
check "nft loads the ruleset it saved" "$(cat "$work/load")" ""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the plan still converges on it" "$(cat "$work/plan")" "nothing to do"
# The same identity without its exclusion is a difference the reader sees.
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*name=martians.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*comment "\(name=martians[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" ip daddr 127.0.0.0/8 counter drop comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "an exclusion removed under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# Prerouting and postrouting, and what a rule sets (0346): marks, DSCP in
# each family, a mark restored and saved, a rule that skips tracking -- in
# its hook's raw chain -- and an output chain that sets a mark, which is a
# route chain. Converged, saved and loaded by nft, and converged again.
write_etc <<'CONF'
firewall {
	input { policy = "accept" }
	forward { policy = "accept" }
	output {
		policy = "accept"
		continue "mail" { protocol = "tcp"; port = 25; set_mark = 9 }
		accept "dns-out" { protocol = "udp"; port = 53; notrack = true }
	}
	prerouting {
		policy = "accept"
		continue "restore" { restore_mark = true }
		continue "voice" { protocol = "udp"; port = 5060; set_mark = "0x20/0xf0"; save_mark = true; set_dscp = "ef" }
		drop "marked" { mark = "0x3/0xf"; ct_mark = 5; dscp = "cs6" }
		continue "ntp" { protocol = "udp"; port = 123; notrack = true }
	}
	postrouting {
		policy = "accept"
		continue "conn" { set_ct_mark = "0x100/0xff00" }
	}
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "prerouting, postrouting and what rules set are applied" \
	"$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "an output chain that sets a mark is a route chain" 'type route hook output priority filter; policy accept;'
has "  and sets it as nft would" 'tcp dport 25 meta mark set 0x00000009 counter comment "name=mail'
has "the mangle prerouting chain" 'type filter hook prerouting priority mangle; policy accept;'
has "  restores the connection's mark" 'meta mark set ct mark counter comment "name=restore'
has "  sets a masked mark, saves it, and sets IPv4's DSCP" \
	'meta nfproto ipv4 udp dport 5060 meta mark set meta mark & 0xffffff2f | 0x00000020 ct mark set meta mark ip dscp set ef counter comment "name=voice'
has "  and IPv6's in a rule of its own" \
	'meta nfproto ipv6 udp dport 5060 meta mark set meta mark & 0xffffff2f | 0x00000020 ct mark set meta mark ip6 dscp set ef counter comment "name=voice'
has "  matches marks and a DSCP" \
	'meta mark & 0x0000000f == 0x00000003 ct mark 0x00000005 ip dscp cs6 counter drop comment "name=marked'
has "the mangle postrouting chain sets a connection mark's bits" \
	'ct mark set ct mark & 0xffff01ff | 0x00000100 counter comment "name=conn'
has "a rule skipping tracking is in prerouting's raw chain" \
	'udp dport 123 notrack counter comment "name=ntp'
has "  and output's, before tracking" 'type filter hook output priority raw; policy accept;'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status lists the chains, the raw ones said as such" \
	"$(grep -cE '^  (prerouting: policy accept|postrouting: policy accept|prerouting, before connection tracking:|output, before connection tracking:)$' "$work/status" || true)" "4"
# Another DSCP under the same identity is a difference the reader sees.
handle=$(nft -a list chain inet netcfgd mangle-prerouting | sed -n 's/.*ip dscp set ef.*name=voice.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd mangle-prerouting | sed -n 's/.*ip dscp set ef.*comment "\(name=voice[^"]*\)".*/\1/p')
nft replace rule inet netcfgd mangle-prerouting handle "$handle" meta nfproto ipv4 udp dport 5060 meta mark set meta mark \& 0xffffff0f \| 0x20 ct mark set meta mark ip dscp set af41 counter comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "another DSCP under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/saved" 2>&1 || true
nft flush ruleset && nft -f "$work/saved" > "$work/load" 2>&1 || true
check "nft loads the ruleset it saved" "$(cat "$work/load")" ""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the plan still converges on it" "$(cat "$work/plan")" "nothing to do"

# A host list's addresses named by a rule (10.1005).
write_etc <<'CONF'
host_list "printers" { mac = []; address = ["10.0.0.20", "2001:db8::20"] }
firewall {
	input {
		policy = "accept"
		accept "print" { protocol = "tcp"; port = 631; from = "@host_list:printers" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a rule naming a host list is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "  its IPv4 address" 'tcp dport 631 ip saddr 10.0.0.20 counter accept comment "name=print'
has "  and its IPv6 one" 'tcp dport 631 ip6 saddr 2001:db8::20 counter accept comment "name=print'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
sed -i 's/"2001:db8::20"/"2001:db8::21"/' "$work/etc/netcfgd.conf"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a list's address changed is a rule planned again" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# Any IP protocol (10.1004): a word, a number with a word, a number without.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		accept "ospf" { protocol = 89 }
		accept "exp" { protocol = 253 }
		drop "odd" { not_protocol = [17, 253] }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "protocols by number are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "a number with a word is written as the word" 'meta l4proto ospf counter accept comment "name=ospf'
has "  and one without, as itself" 'meta l4proto 253 counter accept comment "name=exp'
has "  and excluded the same way" 'meta l4proto != udp meta l4proto != 253 counter drop comment "name=odd'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*name=exp.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*comment "\(name=exp[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" meta l4proto 254 counter accept comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "another number under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# Who sent it (10.1002): a name looked up on this host, and a number.
write_etc <<'CONF'
firewall {
	input { policy = "accept" }
	forward { policy = "accept" }
	output {
		policy = "accept"
		accept "root-out" { user = "root"; not_group = 65534 }
	}
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "an owner is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the user by id and a group excluded" 'meta skuid 0 meta skgid != 65534 counter accept comment "name=root-out'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd output | sed -n 's/.*name=root-out.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd output | sed -n 's/.*comment "\(name=root-out[^"]*\)".*/\1/p')
nft replace rule inet netcfgd output handle "$handle" meta skuid 1 meta skgid != 65534 counter accept comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "another owner under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# Connections per source (10.1001): nft's own `ct count over`, a set per family.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		reject "ssh-conns" { protocol = "tcp"; port = 22; state = "new"; connections_over = 4; reset = true }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a connection count is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "IPv4 sources counted in their set" '{ ip saddr ct count over 4 } counter reject with tcp reset comment "name=ssh-conns'
has "and IPv6 sources in theirs" '{ ip6 saddr ct count over 4 } counter reject with tcp reset comment "name=ssh-conns'
check "  one set and one rule a family" \
	"$(grep -c 'ct count over 4 } counter packets 0 bytes 0 reject with tcp reset comment "name=ssh-conns' "$work/listed" || true) $(grep -c 'set conn-' "$work/listed" || true)" "2 2"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*ip saddr ct count.*name=ssh-conns.*# handle \([0-9]*\).*/\1/p')
set4=$(nft list chain inet netcfgd input | sed -n 's/.*add @\(conn-[0-9a-f]*-4\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*ip saddr ct count.*comment "\(name=ssh-conns[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" meta nfproto ipv4 tcp dport 22 ct state new add @"$set4" { ip saddr ct count over 5 } counter reject with tcp reset comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "another count under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# A rate for the whole rule (10.1000): within it, and past it beside a log --
# whose own rate is a `limit` too, so the reader has to tell the two apart.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		accept "ping" { protocol = "icmp"; limit = "10/1s" }
		drop "flood" { protocol = "udp"; limit_over = "100/1m"; log = true }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "whole-rule rates are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "a rate within" 'meta l4proto icmp limit rate 10/second burst 10 packets counter accept comment "name=ping'
has "a rate past, in the verdict's rule" 'meta l4proto udp limit rate over 100/minute burst 100 packets counter drop comment "name=flood'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*accept.*name=ping.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*accept comment "\(name=ping[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" meta l4proto icmp limit rate 20/second burst 20 packets counter accept comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "another rate under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# TCP flags (10.999): a new connection that is not a SYN, and the Christmas tree.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "not-syn" { protocol = "tcp"; state = "new"; not_tcp_flags = "syn" }
		drop "xmas" { protocol = "tcp"; tcp_flags = ["fin", "psh", "urg"]; not_tcp_flags = "syn" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "TCP flags are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "a new connection that is not a SYN" \
	'tcp flags ! syn ct state new counter drop comment "name=not-syn'
has "and flags that must be set beside one that must be clear" \
	'tcp flags & (fin | syn | psh | urg) == fin | psh | urg counter drop comment "name=xmas'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*name=xmas.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*comment "\(name=xmas[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" tcp flags \& \(fin \| syn \| psh\) == fin \| psh counter drop comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "other flags under the same identity are planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# What a reject answers with (10.998).
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		reject "lan" { from = "10.9.0.0/16"; reject_with = "admin-prohibited" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a reject's answer is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the kernel answers admin-prohibited" 'ip saddr 10.9.0.0/16 counter reject with icmpx admin-prohibited comment "name=lan'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*name=lan.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*comment "\(name=lan[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" ip saddr 10.9.0.0/16 counter reject with icmpx host-unreachable comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "another answer under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# The source port (10.997), a kernel rule per entry, and the ones excluded.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		accept "dns" { protocol = "udp"; source_port = [53, "1024-65535"]; not_source_port = 1900 }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "source ports are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "a source port" 'udp sport 53 udp sport != 1900 counter accept comment "name=dns'
has "and a source range beside it" 'udp sport 1024-65535 udp sport != 1900 counter accept comment "name=dns'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*sport 53 .*name=dns.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*sport 53 .*comment "\(name=dns[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" udp sport 54 udp sport != 1900 counter accept comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a source port swapped under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# A per-source meter (10.885) in a unit nft can print (10.898): 8 in 15 minutes
# is the same bucket as 32 an hour with a burst of 8, and nft has no word for a
# 900-second unit -- it printed `8/error`, and a ruleset saved from it would not
# load back. Saved and loaded again here, and the plan still converges -- with
# prefixes beside it, which nft compiles from text as a load of their leading
# bytes where netcfgd writes the whole address masked (10.899). An icmp guard
# is IPv4's alone: an IPv6 meter beside `icmp type` is a rule nft prints and
# cannot read back (10.905).
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "ssh-guard" { protocol = "tcp"; port = 22; state = ["new"]; over = "8/15m" }
		drop "ping-flood" { protocol = "icmp"; icmp_type = "echo-request"; over = "20/60s" }
		accept "nets" { from = ["192.168.7.0/24", "10.16.0.0/12", "2001:db8::/32", "2001:db8:8000::/33"] }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a per-source meter is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
check "its rate is in a unit nft has a word for, in each family's meter" \
	"$(grep -c 'limit rate over 32/hour burst 8 packets' "$work/listed" || true)" "2"
check "and nothing in the table is printed as an error" "$(grep -c 'error' "$work/listed" || true)" "0"
nft list ruleset > "$work/saved" 2>&1
nft flush ruleset
check "a ruleset saved from it loads back" "$(nft -f "$work/saved" 2>&1 | head -2)" ""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the plan has nothing to do with what was loaded, prefixes and all" \
	"$(cat "$work/plan")" "nothing to do"

# `log` beside `over` (0338): the log's rule counts the meter and hands the
# answer to the verdict's in the mark's reserved bit. Counted once a packet,
# two echo requests in a minute pass and the rest are dropped -- counted twice,
# as a second meter would, only one would. Saved and loaded back with nft too.
write_etc <<'CONF'
firewall {
	input {
		policy = "accept"
		drop "ping-guard" { protocol = "icmp"; icmp_type = "echo-request"; over = "2/60s"; log = true }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a logged guard is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
# One pair, IPv4's: an icmp guard counts in one family (10.905).
check "the log's rule clears the bit, counts the meter, sets the bit and logs" \
	"$(grep -c 'icmp type echo-request meta mark set meta mark & 0x7fffffff update @over-' "$work/listed" || true)" "1"
check "  and logs past the meter at its own rate" \
	"$(grep -c 'meta mark set meta mark | 0x80000000 limit rate 10/minute burst 5 packets log prefix "netcfgd input/ping-guard: "' "$work/listed" || true)" "1"
check "the drop matches the bit in the meter's place and clears it" \
	"$(sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/' "$work/listed" |
		grep -c 'icmp type echo-request meta mark & 0x80000000 == 0x80000000 meta mark set meta mark & 0x7fffffff counter drop comment "name=ping-guard' || true)" "1"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
ip link set lo up
check "two pings of five pass a guard of two a minute" \
	"$(ping -c 5 -i 0.2 -W 1 127.0.0.1 2>/dev/null | grep -o '[0-9]* received')" "2 received"
"$ncfg" status > "$work/status" 2>&1 || true
check "  and ncfg status counts the three it dropped, under the log's meter" \
	"$(grep -cE '^    drop ping-guard protocol icmp type 8 over, as its log counted: 3 packets, [0-9]+ bytes$' "$work/status" || true)" "1"
check "  the log's row naming the meter" \
	"$(grep -cE '^    log ping-guard protocol icmp type 8 over 2/60s$' "$work/status" || true)" "1"
nft list ruleset > "$work/saved" 2>&1
nft flush ruleset
check "a ruleset with a logged guard loads back" "$(nft -f "$work/saved" 2>&1 | head -2)" ""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the plan has nothing to do with what was loaded" "$(cat "$work/plan")" "nothing to do"

# Flow offload (0319) beside NAT, saved and loaded back with nft (10.900): its
# chain and flowtable were named `offload`, a keyword to nft's grammar, so a
# ruleset saved with them would not load at all. Two applies, since the
# flowtable names devices the first one makes.
write_etc <<'CONF'
device wan8 { kind = "dummy" }
device lan8 { kind = "dummy" }
interface wan8 {
	config = "192.0.2.8/24"
	nat = true
	forwarding = true
}
interface lan8 {
	config = "192.168.8.1/24"
	forwarding = true
}
global { flow_offload = "software" }
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
has "the flowtable is written under a name nft reads as one" 'flowtable fastpath {'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
nft list ruleset > "$work/saved" 2>&1
nft flush ruleset
check "a ruleset with flow offload in it loads back" "$(nft -f "$work/saved" 2>&1 | head -2)" ""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the plan has nothing to do with what was loaded" "$(cat "$work/plan")" "nothing to do"
ip link del wan8 2>/dev/null || true
ip link del lan8 2>/dev/null || true

# The tunnel and IPsec protocols (0335), and sctp's ports where tcp's are.
write_etc <<'CONF'
firewall {
	input {
		policy = "drop"
		accept "established" { state = ["established", "related"] }
		accept "gre" { protocol = "gre"; from = ["192.0.2.7"] }
		accept "esp" { protocol = "esp" }
		accept "sit" { protocol = "sit" }
		accept "diameter" { protocol = "sctp"; port = 3868 }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "tunnel protocol rules are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the kernel matches gre from the peer" 'meta l4proto gre ip saddr 192.0.2.7 counter accept comment "name=gre'
has "and esp" 'meta l4proto esp counter accept comment "name=esp'
has "and sit's protocol 41" 'meta l4proto ipv6 counter accept comment "name=sit'
has "and an sctp port" 'sctp dport 3868 counter accept comment "name=diameter'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status names the protocol" \
	"$(grep -c '^    accept esp protocol esp' "$work/status" || true)" "1"
# Another protocol under the same identity is a difference the reader sees.
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*name=esp.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*comment "\(name=esp[^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" meta l4proto ah accept comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a protocol swapped under the same identity is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# MSS clamping (0334): a chain of its own at the forward hook, priority
# mangle, two rules for the interface, read back so the plan converges.
write_etc <<'CONF'
device wan9 { kind = "dummy" }
interface wan9 {
	config = "192.0.2.9/24"
	clamp_mss = true
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "an interface clamping the MSS is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the chain sits at the forward hook before the filter" \
	'type filter hook forward priority mangle; policy accept;'
has "and clamps what leaves by the interface" \
	'oifname "wan9" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu'
has "and what arrives by it" \
	'iifname "wan9" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
# One direction deleted by hand is a difference, and is written again.
handle=$(nft -a list chain inet netcfgd mss | sed -n 's/.*iifname "wan9".*# handle \([0-9]*\).*/\1/p')
nft delete rule inet netcfgd mss handle "$handle"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a clamp missing one direction is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
ip link del wan9 2>/dev/null || true

# Slots (0340): a set per family a chain opens for live updates, and a rule
# for each ahead of the chain's first written rule.
write_etc <<'CONF'
firewall {
	input { policy = "accept" }
	forward {
		policy = "drop"
		accept "lan-out" { interface = "lan0" }
		slot "quarantine" { action = "drop"; match = "from" }
		slot "guests" { action = "accept"; match = "to"; timeout = "1h" }
	}
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
has "a slot is a set of one family's addresses, with lifetimes" \
	'set slot-quarantine-4 {'
has "and the IPv6 one beside it" 'set slot-guests-6 {'
check "the slot's default lifetime is both its sets'" \
	"$(grep -c 'timeout 1h' "$work/listed" || true)" "2"
has "its rule matches the source against the set" \
	'ip saddr @slot-quarantine-4 counter drop comment "slot=quarantine match=from timeout=0"'
has "a destination slot, accepting, in IPv6" \
	'ip6 daddr @slot-guests-6 counter accept comment "slot=guests match=to timeout=3600"'
check "the slots come first in their chain, the written rule last" \
	"$(sed -n '/chain forward {/,/}/p' "$work/listed" | grep -o 'slot=quarantine\|slot=guests\|name=lan-out' |
		tr '\n' ' ')" "slot=quarantine slot=quarantine slot=guests slot=guests name=lan-out "
"$probe" --read > "$work/read" 2>&1 || true
check "the reader takes each slot back from its rule" \
	"$(grep -c '^slot forward ' "$work/read" || true) $(grep -c '^refused' "$work/read" || true)" \
	"4 0"
read_has "with its action, match and lifetime" \
	"slot forward guests accept match=to timeout=3600 ipv6"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a table with slots is converged" "$(cat "$work/plan")" "nothing to do"
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status lists a slot by family, with its count" \
	"$(grep -Ec 'slot quarantine: drop what it holds, matched by source, IPv(4|6): [0-9]+ packets?, [0-9]+ bytes' \
		"$work/status" || true)" "2"
nft add element inet netcfgd slot-quarantine-4 '{ 192.0.2.7 }'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a member is not drift" "$(cat "$work/plan")" "nothing to do"
nft add element inet netcfgd slot-guests-6 '{ 2001:db8::7 timeout 30m }'
# A change elsewhere in the firewall replaces the table, and the members go
# with their slots into the new one (0340).
sed -i 's/accept "lan-out" { interface = "lan0" }/accept "lan-out" { interface = "lan1" }/' \
	"$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
has "the apply took the change" 'iifname "lan1" counter accept comment "name=lan-out'
check "a member stays in its slot across the replacement" \
	"$(sed -n '/set slot-quarantine-4 {/,/}/p' "$work/listed" | grep -c '192.0.2.7' || true)" "1"
# What is left becomes its lifetime, so it expires when it would have: the
# kernel's own `expires` on an added member is not asked of it, since a
# kernel refusing it would refuse the whole table.
check "and one with a lifetime keeps what is left of it" \
	"$(sed -n '/set slot-guests-6 {/,/}/p' "$work/listed" |
		grep -Ec '2001:db8::7 timeout 29m[0-9]+s[0-9]*m?s? expires 29m' || true)" "1"
# A live write through the daemon (0340): `ncfg slot` at the root tier, which
# the namespace's uid 0 is. The daemon applies nothing on start, so what
# changes in the kernel is the write alone.
"$build/netcfgd" --fuzznet-dir "" --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon_pid=$!
waited=0
while [ ! -S "$work/run/netcfgd.sock" ] && [ "$waited" -lt 100 ]; do
	sleep 0.1
	waited=$((waited + 1))
done
timeout 30 "$ncfg" slot add quarantine 192.0.2.9 10m > "$work/said" 2>&1 || true
check "ncfg slot add writes a member live" "$(cat "$work/said")" \
	"added 192.0.2.9 to slot \`quarantine\`"
nft list set inet netcfgd slot-quarantine-4 > "$work/listed" 2>&1 || true
check "and the kernel holds it, with its lifetime" \
	"$(grep -Ec '192.0.2.9 timeout 10m' "$work/listed" || true)" "1"
timeout 30 "$ncfg" slot remove quarantine 192.0.2.9 > "$work/said" 2>&1 || true
nft list set inet netcfgd slot-quarantine-4 > "$work/listed" 2>&1 || true
check "ncfg slot remove takes it out again" "$(grep -c '192.0.2.9' "$work/listed" || true)" "0"
timeout 30 "$ncfg" slot remove quarantine 192.0.2.9 > "$work/said" 2>&1 || true
check "and removing it twice is no error" "$(cat "$work/said")" \
	"removed 192.0.2.9 from slot \`quarantine\`"
timeout 30 "$ncfg" slot add lan-out 192.0.2.9 > "$work/said" 2>&1 || true
check "a name that is not a slot is a static value, refused" \
	"$(grep -c 'is not a slot this configuration opens' "$work/said" || true)" "1"
timeout 30 "$ncfg" slot add quarantine 192.0.2.0/24 > "$work/said" 2>&1 || true
check "and so is a network" "$(grep -c 'single addresses' "$work/said" || true)" "1"
timeout 30 "$ncfg" slot add quarantine 192.0.2.10 > "$work/said" 2>&1 || true
"$ncfg" status > "$work/status" 2>&1 || true
check "ncfg status lists a slot's members under it" \
	"$(grep -A3 'slot quarantine: drop what it holds, matched by source, IPv4' "$work/status" |
		grep -c '^      192.0.2.10$' || true)" "1"
check "a live write is recorded for after a reboot" \
	"$(grep -c '^192.0.2.10 0$' "$work/slot/quarantine" 2>/dev/null || true)" "1"
kill "$daemon_pid" 2>/dev/null || true
wait "$daemon_pid" 2>/dev/null || true
daemon_pid=""

# A reboot, as far as the firewall can tell: the table gone, the record kept.
# One member in the record lapsed while the machine was down.
printf '192.0.2.11 1\n' >> "$work/slot/quarantine"
nft delete table inet netcfgd
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list set inet netcfgd slot-quarantine-4 > "$work/listed" 2>&1 || true
check "the first apply after it writes the recorded members back" \
	"$(grep -c '192.0.2.10' "$work/listed" || true)" "1"
check "less one whose lifetime ran out meanwhile" \
	"$(grep -c '192.0.2.11' "$work/listed" || true)" "0"
# An apply that changes something else leaves the record as it was: on a
# router it is on flash (10.915), and rewriting it every apply wears it.
recorded=$(stat -c '%y %i' "$work/slot/quarantine" 2>/dev/null || echo none)
sed -i 's/accept "lan-out" { interface = "lan1" }/accept "lan-out" { interface = "lan2" }/' \
	"$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 || true
check "and an apply changing something else does not write the record again" \
	"$(stat -c '%y %i' "$work/slot/quarantine" 2>/dev/null || echo none)" "$recorded"

# A slot the document stops declaring takes its members with it.
sed -i '/slot "quarantine"/d' "$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
check "a slot no longer declared is gone, members and all" \
	"$(grep -c 'slot-quarantine' "$work/listed" || true)" "0"
check "and so is its record" "$(test -e "$work/slot/quarantine" && echo kept || echo gone)" \
	"gone"

# A preset (0341): its rules after the written ones, under its own name.
write_etc <<'CONF'
preset "web" {
	input {
		accept "http" { protocol = "tcp"; port = [80, 443] }
	}
}
firewall {
	presets = ["web"]
	input {
		policy = "drop"
		accept "established" { state = ["established", "related"] }
		accept "ssh" { protocol = "tcp"; port = 22 }
	}
	forward { policy = "drop" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
check "a preset's rules follow the written ones in the kernel" \
	"$(sed -n '/chain input {/,/}/p' "$work/listed" | grep -o 'name=[a-z/]*' | tr '\n' ' ')" \
	"name=established name=ssh name=web/http name=web/http "
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and a firewall using a preset is converged" "$(cat "$work/plan")" "nothing to do"

# Zones (10.927): a guest link reaching the uplink and not the LAN, compiled
# into the forward chain after the written rules, each with its reply rule.
cat > "$work/etc/netcfgd.conf" <<'CONF'
zone "guest" { reach = ["internet"]; client_limit = "5mbit" }
zone "internet" { reach = [] }
zone "lan" { reach = ["internet", "guest"] }
device zg0 { kind = "dummy" }
device zw0 { kind = "dummy" }
device zl0 { kind = "dummy" }
interface zg0 { config = "10.71.0.1/24"; zone = "guest" }
interface zw0 { config = "10.72.0.1/24"; zone = "internet" }
interface zl0 { config = "10.73.0.1/24"; zone = "lan" }
firewall {
	input { policy = "accept" }
	forward {
		policy = "drop"
		accept "ssh" { protocol = "tcp"; port = 22 }
	}
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
check "a zone's rules follow the written ones in the kernel" \
	"$(awk '/chain forward \{/{f=1} /chain output \{/{f=0} f' "$work/listed" | grep -o 'name=[a-z0-9<>:]*' | uniq | tr '\n' ' ')" \
	"name=guest>limit:up:zg0 name=guest>limit:down:zg0 name=ssh name=guest>internet:zg0>zw0 name=guest>internet:zw0<zg0 name=lan>guest:zl0>zg0 name=lan>guest:zg0<zl0 name=lan>internet:zl0>zw0 name=lan>internet:zw0<zl0 "
# 10.928: the guest zone's cap, ahead of everything, per client each way.
check "the cap holds what each guest client sends, keyed on its source" \
	"$(grep -c 'iifname "zg0" update @over-[0-9a-f]*-4 { ip saddr timeout 1s limit rate over 625000 bytes/second burst 78125 bytes }.* drop ' "$work/listed" || true)" "1"
check "and what each receives, keyed on its destination" \
	"$(grep -c 'oifname "zg0" update @over-[0-9a-f]*-4 { ip daddr timeout 1s limit rate over 625000 bytes/second burst 78125 bytes }.* drop ' "$work/listed" || true)" "1"
check "the guest link is let out by the uplink" \
	"$(grep -c 'iifname "zg0" oifname "zw0" counter packets 0 bytes 0 accept' "$work/listed" || true)" "1"
check "and the uplink lets only its replies back" \
	"$(grep -c 'iifname "zw0" oifname "zg0" ct state established,related counter packets 0 bytes 0 accept' "$work/listed" || true)" "1"
# lan reaches guest, so the guest link answers the LAN -- replies only.
check "and the guest link reaches into the LAN with replies only" \
	"$(grep 'iifname "zg0" oifname "zl0"' "$work/listed" | grep -vc 'ct state established,related' || true)" "0"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and a firewall with zones is converged" "$(cat "$work/plan")" "nothing to do"

# 10.930: a zone of hosts by address, reached by a zone of links.
cat > "$work/etc/netcfgd.conf" <<'CONF'
zone "printers" { reach = []; hosts = ["192.0.2.10", "192.0.2.20"] }
zone "staff" { reach = ["printers"] }
device zs0 { kind = "dummy" }
interface zs0 { config = "10.74.0.1/24"; zone = "staff" }
firewall {
	input { policy = "accept" }
	forward { policy = "drop" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
check "the staff link reaches each printer by address" \
	"$(grep -c 'ip daddr 192.0.2.[12]0 iifname "zs0" counter packets 0 bytes 0 accept' "$work/listed" || true)" "2"
check "and each printer answers it with replies only" \
	"$(grep -c 'ip saddr 192.0.2.[12]0 oifname "zs0" ct state established,related counter packets 0 bytes 0 accept' "$work/listed" || true)" "2"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and a zone of hosts is converged" "$(cat "$work/plan")" "nothing to do"

# 10.932: a rule naming a slot's members looks the address up in the slot's
# set, live: a member added later is matched with no apply.
cat > "$work/etc/netcfgd.conf" <<'CONF'
device sl0 { kind = "dummy" }
interface sl0 { config = "10.75.0.1/24" }
firewall {
	input {
		policy = "accept"
		slot "printers" { action = "drop"; match = "from" }
	}
	forward {
		policy = "drop"
		accept "to-printers" { to = ["@slot:printers"] }
		drop "not-printers" { protocol = "tcp"; not_to = ["@slot:printers"] }
	}
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
check "a rule naming a slot looks each family up in its set" \
	"$(grep -c 'daddr @slot-printers-[46] counter packets 0 bytes 0 accept comment "name=to-printers' "$work/listed" || true)" "2"
check "a rule excluding a slot looks each family up inverted (0345)" \
	"$(grep -c 'daddr != @slot-printers-[46] counter packets 0 bytes 0 drop comment "name=not-printers' "$work/listed" || true)" "2"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and a rule naming a slot is converged" "$(cat "$work/plan")" "nothing to do"

# 10.933: a slot that only counts -- `action = "none"` -- has its head rule
# with no verdict, so its members go on to the rules naming it.
cat > "$work/etc/netcfgd.conf" <<'CONF'
device sl0 { kind = "dummy" }
interface sl0 { config = "10.75.0.1/24" }
firewall {
	input { policy = "accept" }
	forward {
		policy = "drop"
		slot "printers" { action = "none"; match = "to" }
		accept "to-printers" { to = ["@slot:printers"] }
	}
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
check "a slot that only counts has no verdict" \
	"$(grep -c 'daddr @slot-printers-[46] counter packets 0 bytes 0 comment "slot=printers' "$work/listed" || true)" "2"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and is converged" "$(cat "$work/plan")" "nothing to do"
"$ncfg" status > "$work/status" 2>&1 || true
check "and ncfg status says it counts" \
	"$(grep -c 'slot printers: counts what it holds' "$work/status" || true)" "2"

# Chains of the firewall's own (10.1011), proved by connections over
# loopback: a listener on 7777, dialled from 127.0.0.1 and from 127.0.0.2.
# `guard` drops the second only; a rule after the jump drops the port
# outright, which `jump` comes back to and `goto` never does.
cat > "$work/listen.py" <<'PY'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 7777)); s.listen(8)
s.settimeout(int(sys.argv[1]))
try:
    while True:
        c, _ = s.accept(); c.close()
except OSError:
    pass
PY
dial_from() { # $1 the source address: "through" or "dropped"
	timeout 5 python3 -c '
import socket, sys
s = socket.socket(); s.settimeout(2)
s.bind((sys.argv[1], 0))
try:
    s.connect(("127.0.0.1", 7777)); print("through")
except OSError:
    print("dropped")
' "$1" 2>/dev/null || echo dropped
}
own_chains() { # $1 jump or goto
	cat > "$work/etc/netcfgd.conf" <<CONF
firewall {
	input {
		policy = "accept"
		$1 "to-guard" { protocol = "tcp"; port = 7777; chain = "guard" }
		drop "after" { protocol = "tcp"; port = 7777 }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
	chain "guard" {
		drop "second" { protocol = "tcp"; from = ["127.0.0.2"] }
		jump "deeper" { protocol = "tcp"; chain = "inner" }
	}
	chain "inner" {
		continue "mark" { set_mark = "0x5" }
	}
	chain "spare" { }
}
CONF
}
timeout 60 python3 "$work/listen.py" 50 > /dev/null 2>&1 &
listener=$!
own_chains goto
"$ncfg" apply > "$work/apply" 2>&1 || true
check "chains of the firewall's own are applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "a goto as nft writes it" 'tcp dport 7777 counter goto chain-guard comment "name=to-guard'
has "a jump from one chain of the firewall's to another" 'meta l4proto tcp counter jump chain-inner comment "name=deeper'
has "and the chain it goes to" 'chain chain-inner {'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with them" "$(cat "$work/plan")" "nothing to do"
check "goto: what guard passes is decided by the chain's policy, not the rule after" \
	"$(dial_from 127.0.0.1)" "through"
check "  and what guard drops is dropped" "$(dial_from 127.0.0.2)" "dropped"
# `return` (10.1058): back to the rule that jumped, past the drop after it.
cat > "$work/etc/netcfgd.conf" <<'CONF'
firewall {
	input {
		policy = "accept"
		jump "to-guard" { protocol = "tcp"; port = 7777; chain = "guard" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
	chain "guard" {
		return "exempt" { from = ["127.0.0.1"] }
		drop "everybody else" { protocol = "tcp" }
	}
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
nft list ruleset > "$work/listed" 2>&1 || true
has "a return as nft writes it" 'ip saddr 127.0.0.1 counter return comment "name=exempt'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
check "return: who is exempt gets through" "$(dial_from 127.0.0.1)" "through"
check "  and who is not is dropped" "$(dial_from 127.0.0.2)" "dropped"
own_chains jump
"$ncfg" apply > "$work/apply" 2>&1 || true
check "jump: what guard passes comes back, and the rule after drops it" \
	"$(dial_from 127.0.0.1)" "dropped"
# Another chain under the same jump is planned back.
handle=$(nft -a list chain inet netcfgd input | sed -n 's/.*jump chain-guard comment.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd input | sed -n 's/.*jump chain-guard comment "\([^"]*\)".*/\1/p')
nft replace rule inet netcfgd input handle "$handle" tcp dport 7777 counter jump chain-inner comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "another chain under the same jump is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
# A chain of the firewall's own that the kernel lost is planned back -- an
# empty one, so no rule differs and only the chain's absence can say so.
"$ncfg" apply > "$work/apply" 2>&1 || true
nft delete chain inet netcfgd chain-spare
"$ncfg" plan > "$work/plan" 2>&1 || true
check "an empty chain the kernel lost is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
kill "$listener" 2>/dev/null || true
wait "$listener" 2>/dev/null || true

# The reverse-path check (10.1013): nft's own `fib saddr . iif oif missing`,
# as written and read back here; port_forward.sh sends it a forged packet.
cat > "$work/etc/netcfgd.conf" <<'CONF'
firewall {
	prerouting {
		policy = "accept"
		drop "spoofed" { spoofed = true }
	}
	input {
		policy = "accept"
		continue "to-us" { to_type = "local"; set_mark = "0x1" }
		drop "shouted" { to_type = "broadcast"; protocol = "udp" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "the reverse-path check is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "as nft writes it" 'fib saddr . iif oif missing counter drop comment "name=spoofed'
has "and what kind of address a packet is for" 'meta l4proto udp fib daddr type broadcast counter drop comment "name=shouted'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
handle=$(nft -a list chain inet netcfgd mangle-prerouting 2>/dev/null | sed -n 's/.*fib saddr . iif oif missing.*# handle \([0-9]*\).*/\1/p')
comment=$(nft list chain inet netcfgd mangle-prerouting | sed -n 's/.*comment "\(name=spoofed[^"]*\)".*/\1/p')
nft replace rule inet netcfgd mangle-prerouting handle "$handle" counter drop comment "\"$comment\""
"$ncfg" plan > "$work/plan" 2>&1 || true
check "the same rule without the check is planned back" \
	"$(grep -c 'nftables.replace' "$work/plan" || true)" "1"

# A host list read from a file (10.1017): two interval sets a rule looks in,
# filled from the file merged -- an overlap, a range, a duplicate, columns and
# comments, a line that is no address -- and carrying what they hold as a
# digest, so a changed file is planned and an unchanged one is not.
cat > "$work/feed.txt" <<'LIST'
# a feed, as published
10.0.0.0/8
10.1.2.3	seen 2026-12-13
192.0.2.10-192.0.2.20 ; a range
192.0.2.15
198.51.100.0/24
not-an-address
2001:db8::/32
LIST
cat > "$work/etc/netcfgd.conf" <<CONF
host_list "feed" {
	address = ["203.0.113.7"]
	file = ["$work/feed.txt"]
}
firewall {
	input {
		policy = "accept"
		drop "feed" { from = "@host_list:feed" }
	}
	forward { policy = "accept" }
	output { policy = "accept" }
}
CONF
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a list from a file is applied" "$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
nft list set inet netcfgd hosts-feed-4 > "$work/set4" 2>&1 || true
nft list set inet netcfgd hosts-feed-6 > "$work/set6" 2>&1 || true
check "its IPv4 set holds the file merged, and the list's own address" \
	"$(tr -d '\n\t' < "$work/set4" | sed -n 's/.*elements = { \([^}]*\) }.*/\1/p' | tr -d ' ')" \
	"10.0.0.0/8,192.0.2.10-192.0.2.20,198.51.100.0/24,203.0.113.7"
check "its IPv6 set the IPv6 network" \
	"$(tr -d '\n\t' < "$work/set6" | sed -n 's/.*elements = { \([^}]*\) }.*/\1/p' | tr -d ' ')" \
	"2001:db8::/32"
check "the set says what it holds" "$(grep -c 'comment "sha256=' "$work/set4" || true)" "1"
nft list ruleset > "$work/listed" 2>&1 || true
has "the rule looks in the set" 'ip saddr @hosts-feed-4 counter drop comment "name=feed'
"$ncfg" plan > "$work/plan" 2>&1 || true
check "and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"
echo "100.64.0.0/10" >> "$work/feed.txt"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a changed file is planned" "$(grep -c 'nftables.replace' "$work/plan" || true)" "1"
"$ncfg" apply > "$work/apply" 2>&1 || true
check "  and applied" "$(nft list set inet netcfgd hosts-feed-4 | grep -c '100.64.0.0/10' || true)" "1"
# The daemon takes a changed file by itself (10.1017): the set's digest is
# drift, and `on_drift` reconciles by default, so the next pass refills it.
"$build/netcfgd" --fuzznet-dir "" > "$work/daemon.log" 2>&1 &
daemon_pid=$!
waited=0
while [ ! -S "$work/run/netcfgd.sock" ] && [ "$waited" -lt 100 ]; do
	sleep 0.1
	waited=$((waited + 1))
done
echo "198.18.0.0/15" >> "$work/feed.txt"
waited=0
while ! nft list set inet netcfgd hosts-feed-4 2>/dev/null | grep -q '198.18.0.0/15' &&
	[ "$waited" -lt 300 ]; do
	sleep 0.1
	waited=$((waited + 1))
done
check "a running daemon takes a changed list file by itself" \
	"$(nft list set inet netcfgd hosts-feed-4 | grep -c '198.18.0.0/15' || true)" "1"
kill "$daemon_pid" 2>/dev/null || true
wait "$daemon_pid" 2>/dev/null || true
daemon_pid=""

# The binary form (10.1018): the same list packed is the same sets, so
# pointing the list at it plans nothing; then back to the text.
"$ncfg" list pack "$work/feed.txt" "$work/feed.bin" > "$work/said" 2>&1 || true
check "ncfg list pack writes the binary form" \
	"$(head -c 9 "$work/feed.bin" 2>/dev/null | tr -d '\001')" "NCFGLIST"
sed -i "s|$work/feed.txt|$work/feed.bin|" "$work/etc/netcfgd.conf"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and a list reading it instead of the text plans nothing" "$(cat "$work/plan")" \
	"nothing to do"
sed -i "s|$work/feed.bin|$work/feed.txt|" "$work/etc/netcfgd.conf"

# Pinned by sha256: the file that matches is read, one that does not is left
# out and the plan says so, and the list's other entries stay.
pin=$(sha256sum "$work/feed.txt" | cut -d' ' -f1)
sed -i "s|file = \\[\"$work/feed.txt\"\\]|file = [\"$work/feed.txt\"]; sha256 = [\"$pin\"]|" \
	"$work/etc/netcfgd.conf"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "a file its sha256 pins is planned as it was" "$(cat "$work/plan")" "nothing to do"
echo "192.0.2.200" >> "$work/feed.txt"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "one that no longer matches is left out, and the plan says so" \
	"$(grep -c 'host list `feed`: .*feed.txt is not the file its sha256 pins' "$work/plan" || true)" "1"
"$ncfg" apply > "$work/apply" 2>&1 || true
check "  leaving the list's own address" \
	"$(nft list set inet netcfgd hosts-feed-4 | tr -d '\n\t ' | sed -n 's/.*elements={\([^}]*\)}.*/\1/p')" \
	"203.0.113.7"

# A list past what one netlink message holds, so the elements go in several:
# five thousand networks, none touching another, so none is merged.
awk 'BEGIN { for (i = 0; i < 5000; i++) printf "10.%d.%d.0/24\n", int(i / 125), i % 125 * 2 }' \
	> "$work/big.txt"
sed -i "s|file = \\[\"$work/feed.txt\"\\]; sha256 = \\[\"$pin\"\\]|file = [\"$work/big.txt\"]|" \
	"$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a list of five thousand networks is applied" \
	"$(grep -c '^ok   nftables.replace' "$work/apply" || true)" "1"
check "  and its set holds every one" \
	"$(nft list set inet netcfgd hosts-feed-4 | grep -o '/24' | wc -l)" "5000"
"$ncfg" plan > "$work/plan" 2>&1 || true
check "  and the next plan has nothing to do with it" "$(cat "$work/plan")" "nothing to do"

# **A few hundred rules**, each a message of the transaction: an answer to
# each filled the receive buffer, and a table that had gone in whole was reported
# as failed (project.md 10.1050).
{
	echo 'firewall {'
	printf '\tinput {\n\t\tpolicy = "accept"\n'
	awk 'BEGIN { for (n = 1; n <= 600; n++)
		printf "\t\taccept \"r%d\" { protocol = \"tcp\"; port = %d }\n", n, 1000 + n }'
	printf '\t}\n}\n'
} > "$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 && code=0 || code=$?
check "six hundred rules are applied, and said to be" \
	"$code $(grep -c '^ok   nftables.replace' "$work/apply" || true)" "0 1"
check "  every one of them there" "$(nft list table inet netcfgd | grep -c dport || true)" "600"

# Taking the firewall out of the document takes it out of the kernel.
: > "$work/etc/netcfgd.conf"
"$ncfg" apply > "$work/apply" 2>&1 || true
check "a document with no firewall removes the table" \
	"$(nft list tables | grep -c 'inet netcfgd' || true)" "0"

echo
if [ "$failures" -eq 0 ]; then
	echo "firewall.sh: all checks passed"
else
	echo "firewall.sh: $failures check(s) failed"
	exit 1
fi
