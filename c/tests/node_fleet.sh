#!/bin/sh
# node_fleet.sh -- an operator of the estate asks a netcfgd node for its
# status (decision 0311, doc/journal.md 10.691). Run by `make test` and `make
# node-fleet-test` against the program the build made; needs no privilege.
#
# Two hosts on localhost, as fuzznet's own `tool/live_ext.py` phase c sets
# them up: A is netcfgd serving its node, made the estate's root by
# `fuzznetd --new-root`; B is a plain fuzznetd, the operator's own, serving
# on this user's default socket under a scratch XDG_RUNTIME_DIR. B joins A's
# estate by verbs (`add peer ... delegable` at A, `add join` at B). Then:
#   - `ncfg status --at A` through B, the third of fuzznet's models, answers
#     A's observation, judged by A's `remote` block: open here;
#   - `ncfg hosts` lists A by the same key, for `--at`;
#   - `rrpc ask at A` answers a plan and refuses an apply, by A's tiers;
#   - `ncfg modem --at A` is A's answer, `reload --at A` A's refusal, and a
#     command that works on this machine is refused with `--at`;
#   - `ncfg tui --at A` runs in a pty and says it has no event stream;
#   - a host that is no member is refused rather than waited on for ever;
#   - with A's `remote` observe tier closed, A denies it and names the tier,
#     and `reload --at estate` reports A failed rather than ok;
#   - and with its admin tier open, a configuration longer than one line,
#     put through B, goes in pieces and lands in A's conf.d whole, its reload
#     seen by `monitor --at A` from A's events cursor; and an
#     apply with a window, confirmed from B, then finds no second window,
#     and a window nobody confirms reverts by itself;
#   - and let only look by the estate's rules, B reads A and changes nothing;
#   - and a name none of them has is refused, as is the start of no key.
#
# HOW IT STOPS: every wait is bounded (socket waits by a count of 0.5 s
# looks, the status by a 90 s deadline), each client call is under
# `timeout`, both daemons are under `timeout -k 5 240`
# and killed by pid at the end on every path (`trap`). The directory is
# mktemp's, checked by shape, and removed at the end.
# **In a network namespace of its own**, `lo` up for the two hosts on it. A's
# empty configuration plans nothing only where nothing on the network is
# netcfgd's: on ml350g6-01, once netcfgd ran its network, A planned to delete the
# storage bridge's 10.1.0.5 -- refused only because this runs without root
# (project.md 10.994). Where there is no namespace to be had it says so and runs
# where it is, as before.
if [ "${1:-}" != inside ]; then
	if unshare -Urn true 2>/dev/null; then
		exec unshare -Urn sh -c 'ip link set lo up && exec sh "$0" inside' "$0"
	fi
	echo "node_fleet: no network namespace here, so this runs on the machine's own network"
fi
here=$(cd "$(dirname "$0")/.." && pwd)
# Each side nameable, so that `make hull-mips` can put a big-endian operator in
# an estate with a little-endian node (10.747). The default is this build's.
N=${NODE_FLEET_DAEMON:-$here/netcfgd}
F=${NODE_FLEET_ROOT:-$here/fuzznet-build/fuzznetd}
OPERATOR=${NODE_FLEET_OPERATOR:-$F}
C=${NODE_FLEET_CLIENT:-$here/ncfg}
# In memory where there is room for it: a node syncs its store as it writes, and
# on a disk others keep busy one sync took 1.4 s and these waits ran out.
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "node_fleet: odd scratch $R"; exit 1;; esac
failed=0
pids=
stop() {
	for p in $pids; do kill -TERM "$p" 2>/dev/null; done
	for p in $pids; do wait "$p" 2>/dev/null; done
	rm -rf "$R"
}
trap stop EXIT
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
logged() { # as check, for a witness that is netcfgd's log: skipped where it is compiled out
	if [ -n "${NCFG_TEST_NOLOG:-}" ]; then printf '%-72s skipped: logging is compiled out\n' "$2"; else check "$@"; fi
}
ask() { # $1 socket, $2 line: one reply line from a fuzznet local socket
	timeout 10 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode()); out = b""
while not out.endswith(b"\n"):
    b = s.recv(4096)
    if not b: break
    out += b
print(out.decode(errors="replace").strip())' "$1" "$2" 2>&1
}
# Two ports in the ephemeral range, from the pid, as fuzznet's live tests
# keep theirs (its sec 743).
PA=$((33000 + ($$ % 400) * 2))
PB=$((PA + 1))

mkdir "$R/a" "$R/b" "$R/run" "$R/conf" "$R/xdg"
chmod 700 "$R/xdg"
printf 'global {\n\tcontrol {\n\t\tobserve = "any"\n\t}\n\tremote {\n\t\tobserve = true\n\t}\n}\n' \
	> "$R/conf/netcfgd.conf"

timeout 20 "$F" --fuzznet-dir="$R/a" --new-root --fuzznet-service=1 --fuzznet-product=1 \
	> "$R/root.out" 2>&1
check $? "A's store is made the root of an estate"

FZN_MACHINE_ID=fleet-a timeout -k 5 240 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg "--socket=$R/a.sock" --fuzznet-arg --no-log-file \
	--fuzznet-arg "--udp-port=$PA" --fuzznet-arg --fuzznet-service=1 \
	--fuzznet-arg --fuzznet-product=1 > "$R/a.log" 2>&1 &
pids="$pids $!"
FZN_MACHINE_ID=fleet-b XDG_RUNTIME_DIR=$R/xdg timeout -k 5 300 "$OPERATOR" --fuzznet-dir="$R/b" --no-log-file \
	"--udp-port=$PB" --fuzznet-service=1 --fuzznet-product=1 > "$R/b.log" 2>&1 &
pids="$pids $!"
B=$R/xdg/fuzznet/fuzznetd.sock
n=0
until { [ -S "$R/a.sock" ] && [ -S "$B" ]; } || [ $n -gt 120 ]; do sleep 0.5; n=$((n + 1)); done
[ -S "$R/a.sock" ] && [ -S "$B" ]
check $? "netcfgd serves A's node, and B's fuzznetd this user's default socket"

prekey=$(ask "$B" 'get prekey' | sed -n 's/^ok \([^ ]*\)$/\1/p')
card=$(ask "$R/a.sock" "add peer $prekey delegable" | sed -n 's/^ok \([^ ]*\)$/\1/p')
[ -n "$prekey" ] && [ -n "$card" ] && echo "$card" > "$R/card"
joined=$(ask "$B" "add join $R/card 127.0.0.1 $PA")
[ "${joined%% *}" = ok ]
check $? "B joins A's estate ($(echo "$joined" | cut -c1-40))"
# The join restarts B on its own command line; it is back when it answers.
n=0
until ask "$B" status 2>/dev/null | grep -q '^ok ' || [ $n -gt 60 ]; do sleep 0.5; n=$((n + 1)); done

host=$(ask "$R/a.sock" 'get prekey' | sed -n 's/^ok \(.*\)$/\1/p' | cut -c5-68)
# Until the estate has carried B's membership to A: a wall-clock deadline,
# since each try may itself take a call's wait.
deadline=$(( $(date +%s) + 90 ))
said=
while [ "$(date +%s)" -lt $deadline ]; do
	said=$(XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" status --at "$host" --json 2>&1)
	echo "$said" | grep -q '"links"' && break
	sleep 1
done
echo "$said" | python3 -I -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if "links" in d else 1)'
check $? "ncfg status --at A, through B, answers A's observation"

# The keys an operator asks by (10.692): B lists A among its estate's
# members, the same key `--at` took, so a peer's key is the host a call names.
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" hosts > "$R/nodes.out" 2>&1
grep -qx "$host" "$R/nodes.out"
check $? "ncfg hosts, through B, lists A by the key status --at takes"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" hosts --json 2>/dev/null |
	python3 -I -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if sys.argv[1] in d else 1)' "$host"
check $? "  and --json is a list of them"

# The control vocabulary as one procedure (0312, 10.693), through B, raw:
# a read under A's open `observe`, and a change under its closed `admin`,
# whose request carries a comma for fuzznet's grammar to pass through.
said=$(ask "$B" "rrpc ask at $host 0 {\"request\":\"plan\"}")
echo "$said" | grep -q '^ok ok%20[0-9]*%200%20[0-9]*%20[0-9a-f]\{16\}%0a{"response":"plan"'
check $? "rrpc ask at A answers a plan, A's remote view tier open ($(echo "$said" | cut -c1-30))"
said=$(ask "$B" "rrpc ask at $host 0 {\"request\":\"apply\",\"confirm\":90}")
echo "$said" | grep -qE 'error.*(`|%60)admin(`|%60)'
check $? "  and refuses an apply, its remote root tier closed"

# `ncfg --at` (10.694): a socket verb asked of A through B, as A's socket
# would answer it. `modem` is A's observe tier, open; `reload` its admin
# tier, closed, and A's refusal must come back as A's, naming the tier.
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" modem --at "$host" > "$R/modem.out" 2>&1
check $? "ncfg modem --at A is answered by A ($(head -c 50 "$R/modem.out"))"
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" reload --at "$host" > "$R/reload.out" 2>&1
[ $? -ne 0 ] && grep -q '`admin` tier' "$R/reload.out"
check $? "  ncfg reload --at A is refused by A's closed remote root tier"
# The log (10.1167) names networks and users, so it is `admin` there too.
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" log --at "$host" > "$R/log.out" 2>&1
[ $? -ne 0 ] && grep -q '`admin` tier' "$R/log.out"
check $? "  and so is ncfg log --at A"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" show --at "$host" 2>&1 | grep -q 'works on this machine'
check $? "  a command that works here is refused with --at, not done here"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" apply --at "$host" 2>&1 | grep -q 'confirm-within'
check $? "  and apply --at without a window is refused before anything is asked"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" apply --at "$host" --confirm-within 0 2>&1 | grep -q 'no-rollback'
check $? "  and a window of no seconds is no window (0316)"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" apply --at "$host" --no-rollback "$host" 2>&1 | grep -q 'needs --reason'
check $? "  --no-rollback is refused with no reason"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" apply --at "$host" --no-rollback beef --reason why 2>&1 | grep -q 'same host'
check $? "  and when it names another host than --at"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" apply --no-rollback "$host" --reason why 2>&1 | grep -q 'is for .apply --at'
check $? "  and on this machine"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" apply --at estate --no-rollback estate --reason why 2>&1 | grep -q 'many hosts'
check $? "  and on many hosts"

# `ncfg tui --at A` (10.700), in a pty for four seconds: drawn, then `e` for
# the events pane, which says it has no stream from another node, and `q`
# ends it. Bounded by the pty's own deadline and by `timeout`.
XDG_RUNTIME_DIR=$R/xdg timeout 30 python3 -I -c '
import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], [sys.argv[1], "tui", "--at", sys.argv[2]])
seen = b""
def read_for(seconds):
    global seen
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                seen += os.read(fd, 65536)
            except OSError:
                return
read_for(2.0)
os.write(fd, b"e")  # the events pane
read_for(2.0)
os.write(fd, b"q")
time.sleep(0.5)
try:
    os.kill(pid, 15)
except ProcessLookupError:
    pass
os.waitpid(pid, 0)
sys.stdout.write(seen.decode(errors="replace"))' "$C" "$host" > "$R/tui.out" 2>&1
grep -q 'no stream comes from another node' "$R/tui.out"
check $? "ncfg tui --at A says it has no event stream from another node"

# Nothing under --at falls back to this machine (10.694): `config put` asks
# first and writes locally only where no daemon listens, so with A's admin
# tier closed it must be A's refusal, and the local directory stays empty.
mkdir "$R/bconf"
printf 'device lo {\n\tmanaged = false\n}\n' > "$R/drop.conf"
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" config put --at "$host" --config-dir "$R/bconf" \
	lab "$R/drop.conf" > "$R/put.out" 2>&1
[ $? -ne 0 ] && grep -q '`admin` tier' "$R/put.out" && [ -z "$(ls -A "$R/bconf")" ]
check $? "  config put --at A is A's refusal, and nothing is written here"
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" profile list --at "$host" --config-dir "$R/bconf" \
	> "$R/profiles.out" 2>&1
check $? "  profile list --at A is A's answer ($(head -c 40 "$R/profiles.out"))"

other=$(printf '%064d' 7)
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" status --at "$other" > "$R/other.out" 2>&1
code=$?
[ $code -ne 0 ] && [ $code -ne 124 ]
check $? "  a host that is no member is refused, not waited on ($(head -c 60 "$R/other.out"))"
XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" status --at "no-such-host" 2>&1 | grep -q 'no host of your estate'
check $? "  and a name none of them has is refused as one"
XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" status --at "00000007" 2>&1 | grep -q 'no host of your estate'
check $? "  as is what begins nobody's key"

# A's remote tier closed: the same ask is denied by A, naming the tier.
# A restarted on its store keeps the estate, and B stays a member.
apid=${pids# }
apid=${apid%% *}
kill -TERM "$apid" 2>/dev/null
wait "$apid" 2>/dev/null
printf 'global {\n\tcontrol {\n\t\tobserve = "any"\n\t}\n\tremote {\n\t\tobserve = false\n\t}\n}\n' \
	> "$R/conf/netcfgd.conf"
FZN_MACHINE_ID=fleet-a timeout -k 5 200 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg "--socket=$R/a.sock" --fuzznet-arg --no-log-file \
	--fuzznet-arg "--udp-port=$PA" --fuzznet-arg --fuzznet-service=1 \
	--fuzznet-arg --fuzznet-product=1 > "$R/a2.log" 2>&1 &
pids="$pids $!"
deadline=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -lt $deadline ]; do
	said=$(XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" status --at "$host" 2>&1)
	echo "$said" | grep -q 'denied' && break
	sleep 1
done
echo "$said" | grep -q 'denied.*`view`'
check $? "with A's remote view tier closed, A denies it, naming the tier"
# The GUI's fleet tab (10.710) tells a refusal from a dead node by exactly this
# command's first line of standard error; its probe has only a stand-in.
XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" status --at "$host" --json 2> "$R/denied.err" > "$R/denied.out"
code=$?
[ $code -ne 0 ] && head -1 "$R/denied.err" | grep -q 'denied' && [ ! -s "$R/denied.out" ]
check $? "  status --at A --json says so on the first line of stderr ($(head -c 50 "$R/denied.err"))"

# Propagation (10.708): `reload --at estate` through B is fuzznet's `rrpc do
# at estate`, and A, its remote root tier closed, is reported as failed --
# not as ok, which `ask`'s page for a refusal would have read as.
key16=$(echo "$host" | cut -c1-16)
XDG_RUNTIME_DIR=$R/xdg timeout 90 "$C" reload --at estate > "$R/estate1.out" 2>&1
code=$?
[ $code -eq 1 ] && grep -q "^$key16  failed" "$R/estate1.out" &&
	grep -q '^0 of 1 netcfgd node' "$R/estate1.out"
check $? "reload --at estate reports A failed, its admin tier closed ($(head -c 40 "$R/estate1.out"))"
XDG_RUNTIME_DIR=$R/xdg timeout 10 "$C" status --at estate 2>&1 | grep -q 'brings back only whether'
check $? "  and a read across many hosts is refused before anything is asked"

# A configuration longer than one fuzznet line, put through B (10.695):
# sent in pieces with `askpart` and run by digest, under A's remote admin
# tier, open this time. It lands in A's conf.d, whole, and nothing is
# written here.
apid=${pids##* }
kill -TERM "$apid" 2>/dev/null
wait "$apid" 2>/dev/null
printf 'global {\n\tcontrol {\n\t\tobserve = "any"\n\t}\n\tremote {\n\t\tobserve = true\n\t\tadmin = true\n\t}\n}\n' \
	> "$R/conf/netcfgd.conf"
FZN_MACHINE_ID=fleet-a timeout -k 5 200 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg "--socket=$R/a.sock" --fuzznet-arg --no-log-file \
	--fuzznet-arg "--udp-port=$PA" --fuzznet-arg --fuzznet-service=1 \
	--fuzznet-arg --fuzznet-product=1 > "$R/a3.log" 2>&1 &
pids="$pids $!"
{
	printf 'device lo {\n\tmanaged = false\n}\n'
	i=0
	while [ $i -lt 40 ]; do
		printf '# padding line %02d, so that this drop-in is longer than a line\n' $i
		i=$((i + 1))
	done
} > "$R/big.conf"
# Watching A's events through B while the put lands (10.703): no stream
# crosses the estate, so `monitor --at` polls A's `events` cursor, and the
# put's reload must show up in it. Under `timeout`, and killed after.
XDG_RUNTIME_DIR=$R/xdg timeout 40 "$C" monitor --at "$host" > "$R/monitor.out" 2>&1 &
mpid=$!
n=0
until grep -q '^watching' "$R/monitor.out" 2>/dev/null || [ $n -gt 60 ]; do
	sleep 0.5
	n=$((n + 1))
done
deadline=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -lt $deadline ]; do
	XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" config put --at "$host" --config-dir "$R/bconf" \
		big "$R/big.conf" > "$R/big.out" 2>&1 && break
	sleep 1
done
deadline=$(( $(date +%s) + 20 ))
until grep -qx 'reloaded' "$R/monitor.out" 2>/dev/null || [ "$(date +%s)" -ge $deadline ]; do
	sleep 0.5
done
kill -TERM $mpid 2>/dev/null
wait $mpid 2>/dev/null
grep -qx 'reloaded' "$R/monitor.out"
check $? "monitor --at A shows A reloading for the put, from A's events cursor"
[ "$(wc -c < "$R/big.conf")" -gt 1500 ] && [ -f "$R/conf/conf.d/big.conf" ] &&
	[ "$(grep -c padding "$R/conf/conf.d/big.conf")" = 40 ] && [ -z "$(ls -A "$R/bconf")" ]
check $? "a $(wc -c < "$R/big.conf")-byte config put --at A goes in pieces and lands in A's conf.d whole"

# Propagation again, the admin tier open: carried out on A. Before the
# revert below, since A then refuses a reload of the configuration it
# reverted away from until it is edited -- correctly, and as `failed`. B's
# own fuzznetd serves no netcfgd and is listed as such, not as a failure.
XDG_RUNTIME_DIR=$R/xdg timeout 90 "$C" reload --at estate > "$R/estate2.out" 2>&1
code=$?
[ $code -eq 0 ] && grep -q "^$key16  ok" "$R/estate2.out" &&
	grep -q '^1 of 1 netcfgd node(s) carried it out (2 of 2 host(s) answered, 1 serving no netcfgd)' "$R/estate2.out"
check $? "with its admin tier open, reload --at estate is carried out on A ($(tail -1 "$R/estate2.out" | cut -c1-30))"
# A change asked of A by another host is logged with whom that host says
# it was made for (10.1022): a claim, the key being what is proved.
grep -q 'asks for config_put, for user ' "$R/a3.log"
logged $? "  and A logs each change with the user the asking host names ($(grep -o 'asks for config_put, for user [^ ]*' "$R/a3.log" | head -1))"
# And one pushed by fuzznet's propagation, which is `do` rather than `ask` and
# logged nothing of the kind until 10.1148.
grep -q 'asks for reload, for user ' "$R/a3.log"
logged $? "  and a change pushed to the estate by do is logged so too ($(grep -o 'asks for reload, for user [^ ]*' "$R/a3.log" | head -1))"
# The remote safety path (0312): an apply from another host carries a window,
# and is confirmed from there. A's configuration changes nothing here (lo,
# unmanaged), so the apply has no actions to need privilege for.
XDG_RUNTIME_DIR=$R/xdg timeout 90 "$C" apply --at "$host" --confirm-within 60 \
	> "$R/apply.out" 2>&1
check $? "apply --at A --confirm-within arms a window on A ($(head -c 50 "$R/apply.out"))"
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" confirm --at "$host" > "$R/confirm.out" 2>&1
grep -q 'confirmed' "$R/confirm.out"
check $? "  confirm --at A confirms it"
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" confirm --at "$host" > "$R/confirm2.out" 2>&1
[ $? -ne 0 ] && grep -q 'no confirm window' "$R/confirm2.out"
check $? "  and a second confirm finds no window ($(head -c 60 "$R/confirm2.out"))"
# A change that must not be undone (0316): refused while a window would undo it,
# carried out with no window otherwise, and said loudly on A with who and why.
XDG_RUNTIME_DIR=$R/xdg timeout 90 "$C" apply --at "$host" --confirm-within 60 > /dev/null 2>&1
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" apply --at "$host" --no-rollback "$host" \
	--reason "firmware flashed" > "$R/stands0.out" 2>&1
[ $? -ne 0 ] && grep -q 'would undo this' "$R/stands0.out"
check $? "--no-rollback is refused while a window would undo it ($(tail -1 "$R/stands0.out" | cut -c1-50))"
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" confirm --at "$host" > /dev/null 2>&1
XDG_RUNTIME_DIR=$R/xdg timeout 90 "$C" apply --at "$host" --no-rollback "$host" \
	--reason "firmware flashed" > "$R/stands.out" 2>&1
check $? "--no-rollback applies on A ($(tail -1 "$R/stands.out" | cut -c1-50))"
grep -q 'nothing will undo' "$R/stands.out"
check $? "  and the one who asked is told nothing will undo it"
grep -q 'NO ROLLBACK:.*firmware flashed' "$R/a3.log" && grep -q 'NO ROLLBACK: applied' "$R/a3.log"
logged $? "  and A logs who asked, why, and that it stands"
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" confirm --at "$host" > "$R/stands2.out" 2>&1
[ $? -ne 0 ] && grep -q 'no confirm window' "$R/stands2.out"
check $? "  and no window was armed"
# And one nobody confirms undoes itself: what stops an operator who cut
# themselves off from being cut off for good.
XDG_RUNTIME_DIR=$R/xdg timeout 90 "$C" apply --at "$host" --confirm-within 3 \
	> "$R/apply2.out" 2>&1
# Waited for by what A says, not by a sleep: the window is A's loop to close,
# and how soon it does is A's tick, which a fixed sleep would be guessing.
deadline=$(( $(date +%s) + 30 ))
[ -n "${NCFG_TEST_NOLOG:-}" ] ||
	until grep -qi 'revert' "$R/a3.log" || [ "$(date +%s)" -ge $deadline ]; do sleep 0.5; done
XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" confirm --at "$host" > "$R/confirm3.out" 2>&1
[ $? -ne 0 ] && grep -qi 'revert' "$R/a3.log"
logged $? "  and a window nobody confirms reverts by itself ($(grep -i revert "$R/a3.log" | tail -1 | cut -c1-50))"

# A's own firewall taken over from B (10.1057): the review read across the
# estate, the switch under a window only B confirms, and undone where B does not.
# It is loaded in this namespace, which A and B share, so what moves is told by
# A's conf.d and the rules.
PATH=$PATH:/usr/sbin:/sbin
if ! command -v iptables-nft-restore > /dev/null 2>&1; then
	echo "node_fleet: no iptables-nft here, so a firewall taken over from afar is not tried"
else
	old() { iptables-nft-save 2>/dev/null | sed -n 's/^:INPUT \([A-Z]*\).*/\1/p' | head -1; }
	printf '*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n' |
		iptables-nft-restore
	XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" firewall import --at "$host" > "$R/import.out" 2>&1
	grep -q 'port = 22' "$R/import.out" && grep -q "import take --at $host" "$R/import.out" && [ "$(old)" = DROP ] && [ ! -e "$R/conf/conf.d/firewall.conf" ]
	check $? "firewall import --at A shows A's iptables in netcfgd's words, and changes nothing"
	XDG_RUNTIME_DIR=$R/xdg timeout 60 "$C" firewall import take --at "$host" --confirm-within 8 \
		--config-dir "$R/bconf" > "$R/take.out" 2>&1
	deadline=$(( $(date +%s) + 8 ))
	until [ "$(old)" = ACCEPT ] || [ "$(date +%s)" -ge $deadline ]; do sleep 0.2; done
	[ "$(old)" = ACCEPT ] && [ -f "$R/conf/conf.d/firewall.conf" ] && [ -z "$(ls -A "$R/bconf")" ] &&
		grep -q "ncfg confirm --at $host" "$R/take.out"
	check $? "  take --at A switches A to it, and writes nothing here ($(head -c 50 "$R/take.out"))"
	XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" firewall import take --at estate 2>&1 | grep -q 'ask each node with'
	check $? "  and the whole estate at once is refused"
	deadline=$(( $(date +%s) + 40 ))
	until [ "$(old)" = DROP ] || [ "$(date +%s)" -ge $deadline ]; do sleep 0.5; done
	[ "$(old)" = DROP ] && [ ! -e "$R/conf/conf.d/firewall.conf" ]
	check $? "  not confirmed from here, A has its own rules back"
fi

# The estate's rules (fuzznet's sec 1899): every machine let look and no more, and
# B, a member, reads what A's `remote` opens to its estate and changes nothing,
# though that opens admin and A takes no visitor.
# **Rules start from everything allowed** (fuzznet sec 1935): a rule that gives `look`
# holds nobody to it unless the start is each machine's own, `none`, as here -- which
# is also what lets B reload A again once the rule is gone, by A's `remote`.
ask "$R/a.sock" 'set rule default none' > /dev/null
rule=$(ask "$R/a.sock" 'add rule look everything all machine:all' | sed -n 's/^ok \([^ ]*\).*/\1/p')
said_by() { # $1 a word to wait for, 2.. the command: its answer, asked again for 20 s
	word=$1
	shift
	deadline=$(( $(date +%s) + 20 ))
	while :; do
		XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" "$@" > "$R/ruled.out" 2>&1
		code=$?
		grep -q "$word" "$R/ruled.out" && return 0
		[ "$(date +%s)" -lt $deadline ] || return 1
		sleep 0.5
	done
}
said_by "the estate's rules" reload --at "$host" && [ $code -ne 0 ] && [ -n "$rule" ]
check $? "a member the estate's rules let look cannot reload A ($(tail -1 "$R/ruled.out" | cut -c1-40))"
said_by '"links"' status --at "$host" --json && [ $code -eq 0 ]
check $? "  and reads its status, though A takes no visitor"
XDG_RUNTIME_DIR=$R/xdg timeout 30 "$C" plan --at "$host" > "$R/ruled.out" 2>&1
check $? "  and its plan ($(tail -1 "$R/ruled.out" | cut -c1-40))"
ask "$R/a.sock" "remove rule $rule" > /dev/null
said_by reloaded reload --at "$host" && [ $code -eq 0 ]
check $? "  the rule gone, it reloads A again ($(tail -1 "$R/ruled.out" | cut -c1-40))"
# The same from A by netcfgd's own command, of B's machine, which B tells the estate a
# minute after it started. A's root node is what `ncfg` finds with no host of its own.
mkdir "$R/aroot" "$R/xdg2" "$R/home2"
chmod 700 "$R/xdg2" "$R/home2"
ln -s "$R/a.sock" "$R/aroot/fuzznet.sock"
bkey=$(ask "$B" 'get identity' | cut -d' ' -f2)
from_a() {
	env -u XDG_CONFIG_HOME -u XDG_STATE_HOME -u XDG_DATA_HOME HOME="$R/home2" \
		XDG_RUNTIME_DIR="$R/xdg2" timeout 30 "$C" "$@" --run-dir "$R/aroot"
}
deadline=$(( $(date +%s) + 90 ))
until from_a hosts let "$bkey" view > "$R/let.out" 2>&1 || [ "$(date +%s)" -ge $deadline ]; do sleep 1; done
grep -q 'may look at' "$R/let.out"
check $? "ncfg hosts let B view, at A ($(tail -1 "$R/let.out" | cut -c1-60))"
from_a hosts let --json > "$R/lets.out" 2>&1
python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(0 if [r["tier"] for r in d] == ["view"] else 1)' "$R/lets.out"
check $? "  is listed ($(cut -c1-60 "$R/lets.out"))"
said_by "the estate's rules" reload --at "$host" && [ $code -ne 0 ] && said_by '"links"' status --at "$host" --json
check $? "  and B looks at A and changes nothing"
from_a hosts let "$host" none > "$R/let.out" 2>&1
[ $? -ne 0 ] && grep -q 'is this machine' "$R/let.out"
check $? "  A does not take from its own machine what it could not give back"
from_a hosts let "$bkey" admin > "$R/let.out" 2>&1 && from_a hosts let > "$R/lets.out" 2>&1 &&
	[ "$(wc -l < "$R/lets.out")" = 1 ] && grep -q 'admin$' "$R/lets.out" && said_by reloaded reload --at "$host"
check $? "  admin takes the place of what was said, and B reloads A ($(cut -c1-40 "$R/lets.out"))"
from_a hosts let "$bkey" default > "$R/let.out" 2>&1 && from_a hosts let 2>&1 | grep -q 'no host is held'
check $? "  and default says nothing of it any more"
# B serves no netcfgd, and a status asked of it says so in the words the fleet view reads
# (10.1214): a machine that answers, and not one that is silent.
bhost=$(ask "$B" 'get prekey' | sed -n 's/^ok \(.*\)$/\1/p' | cut -c5-68)
from_a status --at "$bhost" --json > "$R/bare.out" 2>&1
[ $? -ne 0 ] && grep -q 'no procedure status' "$R/bare.out"
check $? "a status asked of a member with no netcfgd says it has none ($(tail -1 "$R/bare.out" | cut -c1-60))"

! grep -q 'runtime error\|Sanitizer' "$R/a.log" "$R/a2.log" "$R/a3.log"
check $? "netcfgd's log carries no sanitizer report"

if [ $failed -ne 0 ]; then
	for f in a.log b.log bare.out root.out a3.log ruled.out let.out lets.out import.out take.out big.out apply.out confirm.out tui.out monitor.out estate1.out estate2.out; do sed "s/^/  $f: /" "$R/$f" | tail -15; done
	echo "node_fleet: some checks FAILED"
	exit 1
fi
echo "node_fleet: all checks passed"
