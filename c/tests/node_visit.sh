#!/bin/sh
# node_visit.sh -- somebody from outside the estate let in by `ncfg visitor`, and
# going there by `ncfg visit` (project.md 10.1049), with netcfgd at both ends and
# no other fuzznet program. Run by `make test`, in a network namespace of its
# own: the machine opens `visitors` and nothing else, so this also holds that its
# port is served for them alone.
#
# HOW IT STOPS: the daemon is under `timeout -k 2 100` and the visits under 60,
# each killed by pid at the end; waits are counts of 0.5 s looks. The directory is
# mktemp's, checked by shape, and removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncv.XXXXXX") || exit 1
case "$R" in "$T"/ncv.?*) ;; *) echo "node_visit: odd scratch $R"; exit 1;; esac
trap 'rm -rf "$R"' EXIT
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
if ! unshare -Urn true 2>/dev/null; then
	echo "node_visit: no user namespaces here, so the port cannot be looked at"
	exit 1
fi
mkdir -p "$R/a" "$R/run" "$R/conf" "$R/home" "$R/xdg"
chmod 700 "$R/a" "$R/home" "$R/xdg"
printf 'global {\n\tremote {\n\t\tvisitors = "view"\n\t}\n}\n' > "$R/conf/netcfgd.conf"
mkdir "$R/shut"
printf 'global { remote { visitors = "laptop" } }\nfirewall { input { policy = "drop" } }\n' \
	> "$R/shut/netcfgd.conf"

unshare -Urn sh -c '
	bin=$1
	R=$2
	ip link set lo up
	ip addr add 192.0.2.7/24 dev lo
	ip route add default dev lo
	timeout -k 2 100 "$bin/netcfgd" --run-dir "$R/run" --config-dir "$R/conf" \
		--no-apply-on-start --fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$R/log" 2>&1 &
	pid=$!
	n=0
	until [ -S "$R/run/fuzznet.sock" ] || [ $n -gt 24 ]; do sleep 0.5; n=$((n + 1)); done
	sleep 1
	cat /proc/net/udp /proc/net/udp6 > "$R/udp"
	owner() { "$bin/ncfg" "$@" --run-dir "$R/run" --config-dir "$R/conf"; }
	# The visitor: a user of their own, with a home and a run directory of theirs.
	guest() {
		env -u XDG_CONFIG_HOME -u XDG_STATE_HOME -u XDG_DATA_HOME HOME="$R/home" \
			XDG_RUNTIME_DIR="$R/xdg" timeout -k 2 60 "$bin/ncfg" "$@"
	}
	owner visitor > "$R/none" 2>&1
	owner visitor let al laptop > "$R/let" 2>&1
	echo $? > "$R/let.status"
	owner visitor > "$R/listed" 2>&1
	# Beside it a configuration whose own firewall shuts the port: said, with the rule.
	"$bin/ncfg" visitor let al laptop --run-dir "$R/run" --config-dir "$R/shut" > "$R/let.shut" 2>&1
	code=$(sed -n "s/^code  *//p" "$R/let")
	sed -n "s/^password  *//p" "$R/let" > "$R/password"

	echo not-the-password-at-all | guest visit "$code" al > "$R/wrong" 2>&1
	echo $? > "$R/wrong.status"

	# In, while it runs.
	guest visit "$code" al < "$R/password" > "$R/visit" 2>&1 &
	visit=$!
	n=0
	until grep -q "^in at " "$R/visit" || ! kill -0 $visit 2>/dev/null || [ $n -gt 60 ]; do
		sleep 0.5
		n=$((n + 1))
	done
	key=$(sed -n "s/^in at //p" "$R/visit")
	start=$(printf %.8s "$key")
	guest status --at "$start" > "$R/status" 2>&1
	echo $? > "$R/status.status"
	owner visitor > "$R/inside" 2>&1
	guest visit name "$start" Cabin > "$R/named" 2>&1
	guest plan --at cabin > "$R/plan" 2>&1
	echo $? > "$R/plan.status"
	guest reload --at cabin > "$R/reload" 2>&1
	echo $? > "$R/reload.status"
	guest visit > "$R/before" 2>&1
	guest visit --json > "$R/visited.json" 2>&1
	owner visitor --json > "$R/visitors.json" 2>&1

	# And put out by the owner.
	owner visitor forbid al > "$R/forbidden" 2>&1
	guest status --at "$key" > "$R/after" 2>&1
	echo $? > "$R/after.status"
	owner visitor > "$R/none.after" 2>&1
	owner visitor address "192.0.2.99 4000" > "$R/address" 2>&1
	owner visitor code new > "$R/code" 2>&1
	n=0
	while kill -0 $visit 2>/dev/null && [ $n -lt 20 ]; do sleep 0.5; n=$((n + 1)); done
	kill -TERM $visit 2>/dev/null
	wait $visit
	kill -TERM $pid 2>/dev/null
	wait $pid 2>/dev/null
' sh "$here" "$R"

# 48090 is BBDA in the hex /proc writes.
grep -q ':BBDA ' "$R/udp"
check $? "a machine open to visitors alone serves its port"
grep -q 'UDP 48090 is served, for visitors from outside it' "$R/log"
check $? "  and says so in its log"
grep -q 'nobody from outside' "$R/none"
check $? "\`ncfg visitor\` says that nobody may come yet"
[ "$(cat "$R/let.status")" = 0 ] && grep -q '^code *FZL1:' "$R/let" && [ -s "$R/password" ]
check $? "\`ncfg visitor let\` prints a code and a password to give"
grep -q 'visitors = "laptop"' "$R/let"
check $? "and says what to write where netcfgd allows less than was given"
grep -q 'accept "visitors" { protocol = "udp"; port = .48090. }' "$R/let.shut" &&
	! grep -q 'firewall here drops' "$R/let"
check $? "and the rule to add, only where its own firewall drops them"
grep -q '^al  *laptop  *-$' "$R/listed"
check $? "and then lists them, with what they may do"
[ "$(cat "$R/wrong.status")" != 0 ] && grep -q 'not let in' "$R/wrong"
check $? "another password is turned away, and said to be"
grep -q '^in at ' "$R/visit"
check $? "\`ncfg visit\` goes in by the code, the name and the password"
[ "$(cat "$R/status.status")" = 0 ] && [ -s "$R/status" ]
check $? "and \`ncfg status --at\` the start of its key answers meanwhile"
grep -q '^al  *laptop  *logged in$' "$R/inside"
check $? "while the owner sees them logged in"
[ "$(cat "$R/plan.status")" = 0 ]
check $? "and \`--at\` the name they gave it does too"
[ "$(cat "$R/reload.status")" != 0 ] && grep -q "not permitted" "$R/reload"
check $? "but a change is refused, netcfgd allowing visitors a look"
grep -q 'Cabin' "$R/before"
check $? "\`ncfg visit\` lists the machine by that name"
python3 -I - "$R" <<'PY'
import json, sys
there, = json.load(open(sys.argv[1] + "/visited.json"))
here = json.load(open(sys.argv[1] + "/visitors.json"))
key = open(sys.argv[1] + "/visit").read().split("in at ")[1].split()[0]
assert there["host"] == key and there["name"] == "Cabin" and there["password"] is True
assert here == {"open": True, "visitors": [{"principal": "login:al", "tier": "laptop", "in": True}]}
PY
check $? "both lists are there as JSON, for a program"
[ "$(cat "$R/after.status")" != 0 ]
check $? "forbidden, they are out at once"
grep -q 'nobody from outside' "$R/none.after"
check $? "and nobody may come again"
grep -q '^192.0.2.99' "$R/address" && grep -q '^code *FZL1:' "$R/code" &&
	[ "$(sed -n 's/^code *//p' "$R/code")" != "$(sed -n 's/^code *//p' "$R/let")" ]
check $? "an address for people outside is taken, and another code drawn"
! grep -rqF "$(cat "$R/password")" "$R/log" "$R/visit" "$R/listed"
check $? "and the password is in no log and no other output"
if [ $failed -ne 0 ]; then
	for f in let wrong visit status plan reload before after address code; do
		echo "-- $f"; head -12 "$R/$f"
	done
	echo "-- log"; tail -20 "$R/log"
	# **netcfgd writes its own half** (10.1061): a machine that lets nobody in and is open
# to its estate, whose `remote` block gains the key and keeps the one it had.
mkdir -p "$R/b" "$R/run2" "$R/conf2/conf.d"
chmod 700 "$R/b"
printf 'global {\n}\n' > "$R/conf2/netcfgd.conf"
printf '# mine\nglobal {\n\tremote {\n\t\tview = true\n\t}\n}\n' > "$R/conf2/conf.d/remote.conf"
unshare -Urn sh -c '
	bin=$1
	R=$2
	ip link set lo up
	ip addr add 192.0.2.7/24 dev lo
	ip route add default dev lo
	timeout -k 2 60 "$bin/netcfgd" --run-dir "$R/run2" --config-dir "$R/conf2" \
		--no-apply-on-start --fuzznet-dir "$R/b" --fuzznet-arg --no-log-file > "$R/log2" 2>&1 &
	pid=$!
	n=0
	until [ -S "$R/run2/fuzznet.sock" ] || [ $n -gt 24 ]; do sleep 0.5; n=$((n + 1)); done
	sleep 1
	"$bin/ncfg" visitor let cy --run-dir "$R/run2" --config-dir "$R/conf2" > "$R/let2" 2>&1
	kill -TERM $pid 2>/dev/null
	wait $pid 2>/dev/null
' sh "$here" "$R"
[ "$(cat "$R/conf2/conf.d/remote.conf")" = "$(printf '# mine\nglobal {\n\tremote {\n\t\tvisitors = "view"\n\t\tview = true\n\t}\n}\n')" ] &&
	[ "$(ls "$R/conf2/conf.d")" = remote.conf ]
check $? "\`ncfg visitor let\` adds how far a visitor may go to the \`remote\` block there is"
! grep -q 'netcfgd here lets a visitor go' "$R/let2"
check $? "  and leaves nothing to write by hand"

exit 1
fi
echo "node_visit: all checks passed"
