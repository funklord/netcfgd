#!/bin/sh
# node_second_user.sh -- another user holds the daemon's events on fuzznet, and a
# third does not (project.md 10.730). fuzznet's own test and 10.729's had one
# account; here a user namespace with subordinate ids gives real uids, judged by
# SO_PEERCRED like any other. `make test` runs it; where a machine has no
# subordinate ids for this user it says so and passes, having looked at nothing.
#
# HOW IT STOPS: the namespace's whole script is under `timeout 60`, the daemon
# under its own `timeout -k 2 30`, each client under `timeout`. The directory is
# mktemp's, checked by shape, removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
# In memory where there is room for it: a node syncs its store as it writes, and
# on a disk others keep busy one sync took 1.4 s and these waits ran out.
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "node_second_user: odd scratch $R"; exit 1;; esac
# The program itself on a disk, as memory is often mounted with no running of
# anything from it.
B=$(mktemp -d /tmp/ncb.XXXXXX) || exit 1
trap 'unshare --map-auto --map-root-user rm -rf "$R" 2>/dev/null; rm -rf "$R"; rm -f "$B/ncfg" "$B/netcfgd"; rmdir "$B"' EXIT
if ! unshare --map-auto --map-root-user --net true 2>/dev/null ||
	! command -v setpriv > /dev/null; then
	echo "node_second_user: no subordinate ids here, so one user is all there is: not looked at"
	exit 0
fi
chmod 755 "$R" "$B"
cp "$here/netcfgd" "$B/netcfgd"
ln -s netcfgd "$B/ncfg"
mkdir -p "$R/a" "$R/run" "$R/conf"
chmod 700 "$R/a"
printf 'global {\n\tcontrol {\n\t\tobserve = "user:daemon"\n\t\troot = "user:daemon"\n\t}\n}\n' > "$R/conf/netcfgd.conf"
cat > "$R/inside.sh" <<'INSIDE'
R=$1
B=$2
timeout -k 2 30 "$B/netcfgd" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$R/log" 2>&1 &
pid=$!
n=0
until [ -S "$R/run/fuzznet.sock" ] || [ $n -gt 20 ]; do sleep 0.5; n=$((n + 1)); done
sleep 2
chmod 755 "$R/run"
as() { # $1 uid, then the command
	u=$1
	shift
	setpriv --reuid="$u" --regid="$u" --clear-groups "$@"
}
as 1 timeout 7 "$B/ncfg" monitor --json --run-dir "$R/run" > "$R/held" 2>&1 &
sleep 1
"$B/ncfg" reload --run-dir "$R/run" > /dev/null 2>&1
as 2 timeout 4 "$B/ncfg" monitor --json --run-dir "$R/run" > "$R/refused" 2>&1
echo $? > "$R/refused.status"
mkdir -p "$R/h1" "$R/h2"
chmod 777 "$R/h1" "$R/h2"
HOME=$R/h1 XDG_RUNTIME_DIR=$R/h1 as 1 timeout 4 "$B/ncfg" hosts --run-dir "$R/run" > "$R/hosts1" 2>&1
echo $? > "$R/hosts1.status"
HOME=$R/h2 XDG_RUNTIME_DIR=$R/h2 as 2 timeout 4 "$B/ncfg" hosts --run-dir "$R/run" > "$R/hosts2" 2>&1
echo $? > "$R/hosts2.status"
# The estate's logins (10.954): the root tier's holder manages them, a user of
# no tier does not, and neither mints a capability under the estate's root.
as 1 timeout 5 "$B/ncfg" login add alice vlan=10 --run-dir "$R/run" > "$R/login1" 2>&1
echo $? > "$R/login1.status"
echo wonderland | as 1 timeout 5 "$B/ncfg" login password alice --run-dir "$R/run" > "$R/login1p" 2>&1
echo $? > "$R/login1p.status"
echo wonderland | as 1 timeout 5 "$B/ncfg" login check alice --run-dir "$R/run" > "$R/login1c" 2>&1
as 2 timeout 5 "$B/ncfg" login list --run-dir "$R/run" > "$R/login2" 2>&1
echo $? > "$R/login2.status"
as 2 timeout 5 "$B/ncfg" login add mallory --run-dir "$R/run" > "$R/login2a" 2>&1
echo $? > "$R/login2a.status"
as 1 timeout 5 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(4); s.connect(sys.argv[1])
s.sendall(b"grant login network " + b"ab" * 32 + b"\n"); print(s.recv(512).decode())' \
	"$R/run/fuzznet.sock" > "$R/grant1" 2>&1
"$B/ncfg" login list --run-dir "$R/run" > "$R/logins" 2>&1
wait %2 2>/dev/null
sleep 1
kill -TERM $pid 2>/dev/null
wait $pid 2>/dev/null
# `any=r` is every local user's on the events alone, so a user holds them too.
printf 'global {\n\tcontrol {\n\t\tobserve = "any"\n\t}\n}\n' > "$R/conf/netcfgd.conf"
rm -f "$R/run/hidden.sock"
timeout -k 2 16 "$B/netcfgd" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$R/log2" 2>&1 &
pid=$!
n=0
until [ -S "$R/run/fuzznet.sock" ] || [ $n -gt 20 ]; do sleep 0.5; n=$((n + 1)); done
sleep 2
chmod 755 "$R/run"
as 2 timeout 8 "$B/ncfg" monitor --json --run-dir "$R/run" > "$R/any" 2>&1 &
sleep 1
"$B/ncfg" reload --run-dir "$R/run" > /dev/null 2>&1
wait $!
kill -TERM $pid 2>/dev/null
wait $pid 2>/dev/null
INSIDE
timeout 60 unshare --map-auto --map-root-user --net sh "$R/inside.sh" "$R" "$B"
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
grep -q '"event":"reloaded"' "$R/held"
check $? "the user \`observe\` names holds the stream ($(head -c 40 "$R/held"))"
[ "$(cat "$R/refused.status")" != 0 ] && grep -q 'would not hold' "$R/refused"
check $? "another user is refused it ($(head -c 70 "$R/refused"))"
[ "$(cat "$R/hosts1.status")" = 0 ]
check $? "that user reads the estate's hosts from root ($(head -c 50 "$R/hosts1"))"
[ "$(cat "$R/hosts2.status")" != 0 ]
check $? "another user does not ($(head -c 70 "$R/hosts2"))"
[ "$(cat "$R/login1.status")$(cat "$R/login1p.status")" = 00 ] &&
	grep -q '^login:alice would be admitted.*vlan=10' "$R/login1c"
check $? "the user \`root\` names keeps a login ($(head -c 60 "$R/login1c"))"
[ "$(cat "$R/login2.status")" != 0 ] && [ "$(cat "$R/login2a.status")" != 0 ] &&
	grep -q 'you are neither' "$R/login2" &&
	grep -q '^login:alice ' "$R/logins" && ! grep -q mallory "$R/logins"
check $? "  another user neither reads nor adds one ($(head -c 60 "$R/login2"))"
grep -q '^denied' "$R/grant1"
check $? "  and no permit mints a login capability ($(head -c 50 "$R/grant1"))"
grep -q '"event":"reloaded"' "$R/any"
check $? "under \`any\`, with no socket, a user hears it ($(head -c 60 "$R/any"))"
[ "$failed" -eq 0 ] && echo "node_second_user: all checks passed"
exit "$failed"
