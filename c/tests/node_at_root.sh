#!/bin/sh
# node_at_root.sh -- `ncfg --at` for a user who is no host of their own
# (project.md 10.1023): the call goes through this machine's root node, as
# `ncfg hosts` does, and a read there goes by `askview`, the procedure root's
# node grants a reader at other hosts. Two netcfgd daemons on localhost, B
# joined to A's estate; the client has no store and no host socket.
#
# Every caller here is uid 0 of the namespace, which is B's node's own user,
# so fuzznet's permit-at admits it whatever the grants say: which users are
# admitted is `hostup.sh`'s check of the permits; this one is the path.
#
# HOW IT STOPS: the whole runs in one network namespace under `timeout -k 5
# 200`; each daemon is under `timeout -k 5 150` and killed by pid at the end on
# every path (`trap`); waits are counts of 0.5 s looks or a 90 s deadline; each
# client call is under `timeout`. The directory is mktemp's, checked by shape,
# and removed at the end.
if [ "${1:-}" != inside ]; then
	if ! unshare -Urn true 2>/dev/null; then
		echo "node_at_root: no network namespace here, so nothing was looked at"
		exit 1
	fi
	exec timeout -k 5 200 unshare -Urn sh -c 'ip link set lo up && exec sh "$0" inside' "$0"
fi
here=$(cd "$(dirname "$0")/.." && pwd)
N=$here/netcfgd
F=$here/fuzznet-build/fuzznetd
C=$here/ncfg
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "node_at_root: odd scratch $R"; exit 1;; esac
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
PA=$((33000 + ($$ % 400) * 2))
PB=$((PA + 1))

mkdir "$R/a" "$R/b" "$R/arun" "$R/brun" "$R/aconf" "$R/bconf" "$R/xdg" "$R/data"
chmod 700 "$R/a" "$R/b" "$R/xdg"
printf 'global {\n\tremote {\n\t\tobserve = true\n\t}\n}\n' > "$R/aconf/netcfgd.conf"
printf 'global {\n}\n' > "$R/bconf/netcfgd.conf"

timeout 20 "$F" --fuzznet-dir="$R/a" --new-root --fuzznet-service=1 --fuzznet-product=1 \
	> "$R/root.out" 2>&1
check $? "A's store is made the root of an estate"
timeout -k 5 150 "$N" --run-dir "$R/arun" --config-dir "$R/aconf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg --no-log-file --fuzznet-arg "--udp-port=$PA" \
	--fuzznet-arg --fuzznet-service=1 --fuzznet-arg --fuzznet-product=1 > "$R/a.log" 2>&1 &
pids="$pids $!"
timeout -k 5 150 "$N" --run-dir "$R/brun" --config-dir "$R/bconf" --no-apply-on-start \
	--fuzznet-dir "$R/b" --fuzznet-arg --no-log-file --fuzznet-arg "--udp-port=$PB" \
	--fuzznet-arg --fuzznet-service=1 --fuzznet-arg --fuzznet-product=1 > "$R/b.log" 2>&1 &
pids="$pids $!"
A=$R/arun/fuzznet.sock
B=$R/brun/fuzznet.sock
n=0
until { [ -S "$A" ] && [ -S "$B" ]; } || [ $n -gt 120 ]; do sleep 0.5; n=$((n + 1)); done
[ -S "$A" ] && [ -S "$B" ]
check $? "two netcfgd daemons serve their nodes"

prekey=$(ask "$B" 'get prekey' | sed -n 's/^ok \([^ ]*\)$/\1/p')
card=$(ask "$A" "add peer $prekey delegable" | sed -n 's/^ok \([^ ]*\)$/\1/p')
[ -n "$prekey" ] && [ -n "$card" ] && echo "$card" > "$R/card"
joined=$(ask "$B" "add join $R/card 127.0.0.1 $PA")
[ "${joined%% *}" = ok ]
check $? "B joins A's estate ($(echo "$joined" | cut -c1-40))"

host=$(ask "$A" 'get prekey' | sed -n 's/^ok \(.*\)$/\1/p' | cut -c5-68)
# The client: no host socket and no store, so it is no host (0314).
client() {
	XDG_RUNTIME_DIR=$R/xdg XDG_DATA_HOME=$R/data timeout 30 "$C" "$@" --run-dir "$R/brun"
}
deadline=$(( $(date +%s) + 90 ))
said=
while [ "$(date +%s)" -lt $deadline ]; do
	said=$(client status --at "$host" --json 2>&1)
	echo "$said" | grep -q '"links"' && break
	sleep 1
done
echo "$said" | python3 -I -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if "links" in d else 1)'
check $? "ncfg status --at A, from a user who is no host, goes through B's root node"
[ ! -e "$R/xdg/fuzznet" ] && [ ! -e "$R/data/fuzznet" ]
check $? "  and starts no host for that user"

# B's own list of the estate can lag the call that reached A, which named A
# by its whole key: asked until it lists A, by the same deadline.
while :; do
	client hosts > "$R/hosts.out" 2>&1
	grep -qx "$host" "$R/hosts.out" && break
	[ "$(date +%s)" -lt $deadline ] || break
	sleep 0.5
done
grep -qx "$host" "$R/hosts.out"
check $? "ncfg hosts lists A by the key --at takes"
client status --at "$(echo "$host" | cut -c1-12)" --json 2>/dev/null | grep -q '"links"'
check $? "  and --at the start of A's key is resolved by root's hosts"

client plan --at "$host" > "$R/plan.out" 2>&1
check $? "ncfg plan --at A is a read, carried by askview ($(head -c 40 "$R/plan.out"))"
said=$(ask "$B" "rrpc askview at $host 0 {\"request\":\"reload\"}")
echo "$said" | grep -q 'reads%20alone\|reads alone'
check $? "  and askview at A refuses a change ($(echo "$said" | cut -c1-40))"
# A change goes by `askview` first and, told it is no read, by `ask`: the
# refusal heard is A's admin tier, not askview's.
client reload --at "$host" > "$R/reload.out" 2>&1
[ $? -ne 0 ] && grep -q 'admin' "$R/reload.out" && ! grep -q 'reads alone' "$R/reload.out"
check $? "ncfg reload --at A goes by ask, refused by A's closed admin tier ($(head -c 50 "$R/reload.out"))"
client wifi scan wlan0 --at "$host" > "$R/scan.out" 2>&1
[ $? -ne 0 ] && grep -q 'laptop' "$R/scan.out" && ! grep -q 'reads alone' "$R/scan.out"
check $? "  and a request above view that is no write, by A's laptop tier ($(head -c 50 "$R/scan.out"))"

# A grant there (10.1025): A's remote gives B view alone, so A refuses it.
client control user nobody view --at "$host" > "$R/grant.out" 2>&1
[ $? -ne 0 ] && grep -q 'admin' "$R/grant.out" && ! grep -q 'user "nobody"' "$R/aconf/netcfgd.conf"
check $? "a grant at A is refused by A's closed admin tier ($(head -c 50 "$R/grant.out"))"

# The same user now a host of their own in no estate, as whoever only visits
# elsewhere is (10.1049): what they reached through root they still do.
XDG_RUNTIME_DIR=$R/xdg XDG_DATA_HOME=$R/data timeout -k 2 60 "$C" host > "$R/own.log" 2>&1 &
pids="$pids $!"
n=0
until [ -S "$R/xdg/fuzznet/fuzznetd.sock" ] || [ $n -gt 40 ]; do sleep 0.5; n=$((n + 1)); done
client hosts > "$R/hosts.own" 2>&1
[ -S "$R/xdg/fuzznet/fuzznetd.sock" ] && grep -qx "$host" "$R/hosts.own"
check $? "a user who is a host in no estate still lists this machine's ($(head -c 40 "$R/hosts.own"))"
client status --at "$(echo "$host" | cut -c1-12)" --json 2> "$R/own.out" | grep -q '"links"'
check $? "  and reaches A through it ($(head -c 60 "$R/own.out"))"

[ $failed -ne 0 ] && { tail -5 "$R/a.log"; tail -5 "$R/b.log"; }
exit $failed
