#!/bin/sh
# login_relay.sh -- an access point's host that may not check a password asks
# one that may (project.md 10.963, 10.965). Two nodes of one estate: its root's,
# run by fuzznetd, and netcfgd's, which joins it and is no authority. What
# FreeRADIUS runs is run by hand here.
#
#   - the password is checked over there, and a right one comes back with its
#     VLAN, given or proved by MSCHAPv2; a wrong one is refused;
#   - with the root's node stopped nobody is let in by a password, the log saying
#     that none answered, inside the 10 s FreeRADIUS gives a program; a
#     certificate is still decided here;
#   - with one of two such hosts stopped, whichever is asked first, a login
#     reaches the other;
#   - `ncfg login authority` says which of these it is;
#   - and once made an authority, netcfgd's host decides by itself.
#
# HOW IT STOPS: every wait is counted or under `timeout`, each node is under
# `timeout -k 5 590`, and the directory is mktemp's, checked by shape.
here=$(cd "$(dirname "$0")/.." && pwd)
# In memory where there is room for it: a node syncs its store as it writes, and
# on a disk others keep busy one sync took 1.4 s and these waits ran out.
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "login_relay: odd scratch $R"; exit 1;; esac
trap 'rm -rf "$R"' EXIT
if ! unshare -Urn true 2>/dev/null; then
	echo "login_relay: no user namespaces here, so the join cannot be run"
	exit 1
fi
cat > "$R/case.sh" <<'CASE'
here=$1
R=$2
F=$here/fuzznet-build/fuzznetd
N=$here/netcfgd
C=$here/ncfg
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
ask() { # $1 socket, $2 line: one reply line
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
ip link set lo up
mkdir -p "$R/o" "$R/n" "$R/run" "$R/conf"
chmod 00700 "$R/o" "$R/n"
# `remote` opens the node's port, which a join asks from.
printf 'global {\n\tremote {\n\t\tobserve = true\n\t}\n}\n' > "$R/conf/netcfgd.conf"
timeout 20 "$F" --fuzznet-dir="$R/o" --new-root --fuzznet-service=1 --fuzznet-product=1 \
	> "$R/root.out" 2>&1
timeout -k 5 590 "$F" --fuzznet-dir="$R/o" --socket="$R/o.sock" --no-log-file --udp-port=34300 \
	--fuzznet-service=1 --fuzznet-product=1 > "$R/o.log" 2>&1 &
owner=$!
timeout -k 5 590 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/n" --fuzznet-arg --no-log-file --fuzznet-arg --fuzznet-service=1 \
	--fuzznet-arg --fuzznet-product=1 > "$R/n.log" 2>&1 &
daemon=$!
S=$R/run/fuzznet.sock
n=0
until { [ -S "$R/o.sock" ] && [ -S "$S" ]; } || [ $n -gt 60 ]; do sleep 0.5; n=$((n + 1)); done
[ -S "$R/o.sock" ] && [ -S "$S" ]
check $? "an owner's node and netcfgd's are up"
ask "$R/o.sock" "set setting host net/address 127.0.0.1 34300" > /dev/null
code=$(ask "$R/o.sock" "add invite delegable 600" | sed -n 's/^ok //p')
printf '%s\n' "$code" | timeout 60 "$C" pair join - --run-dir "$R/run" > "$R/joined" 2>&1
check $? "netcfgd's node joins the owner's estate"
n=0
until [ -S "$S" ] && ask "$S" status | grep -q '^ok ' || [ $n -gt 60 ]; do sleep 0.5; n=$((n + 1)); done
ask "$R/o.sock" "set setting estate auth/method/network mschap" > /dev/null
ask "$R/o.sock" "set login network login:alice vlan=10" > /dev/null
ask "$R/o.sock" "set login-password login:alice clientPass" > /dev/null
print=$(printf 'a phone, der' | sha256sum | cut -d' ' -f1)
ask "$R/o.sock" "set login-certificate login:alice $print" > /dev/null
L() { timeout 15 "$C" login "$@" --run-dir "$R/run"; }
n=0
until { L list 2>/dev/null | grep -q '^login:alice ' && L certificate list 2>/dev/null | grep -q "^$print " &&
	L authority list 2>/dev/null | grep -q '  answers$'; } || [ $n -gt 90 ]; do sleep 1; n=$((n + 1)); done
L authority list > "$R/list" 2>&1
grep -q '^[0-9a-f]*  answers$' "$R/list" && ! grep -q 'this host' "$R/list" && grep -q '^the only one' "$R/list"
check $? "the login is here, and who checks it is the owner's host alone"
# The same three lists, as `--json` has them.
{ L list --json; L certificate list --json; L authority list --json; } > "$R/json" 2> /dev/null
python3 -I -c 'import json, sys
text, at, got = open(sys.argv[1]).read(), 0, []
while text[at:].strip():
    while text[at].isspace(): at += 1
    one, at = json.JSONDecoder().raw_decode(text, at)
    got.append(one)
logins, certificates, who = got
assert logins == [{"principal": "login:alice", "attributes": "vlan=10"}]
assert certificates == [{"sha256": sys.argv[2], "principal": "login:alice", "device": ""}]
assert [a["how"] for a in who["authorities"]] == ["answers"] and who["unlisted"] == 0 and who["at_hand"] is True' \
	"$R/json" "$print"
check $? "  and all three lists as JSON"

mkdir -p "$R/fr/handshake"
printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(printf 'a phone, der' | base64)" \
	> "$R/fr/handshake/phone.pem"
mac=02-00-00-00-01-0C
given() { USER_NAME=alice USER_PASSWORD=$1 NCFG_RUN_DIR=$R/run timeout 12 "$C" login radius password "$R/fr" $mac; }
proved() { NCFG_RUN_DIR=$R/run timeout 12 "$C" login radius challenge "$R/fr" $mac user=alice D02E4386BCE91226 "$1"; }
answer=82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df
given clientPass > "$R/out" 2>&1 && grep -q '^Tunnel-Private-Group-Id = "10"$' "$R/out"
check $? "a right password is admitted from over there, with its VLAN ($(head -c 60 "$R/out"))"
given wrong > "$R/out" 2>&1
[ $? -eq 1 ]
check $? "  and a wrong one refused"
proved $answer > "$R/out" 2>&1 && grep -qi '^NT_KEY: 41c00c584bd2d91c4017a2a12fa59f3f$' "$R/out"
check $? "a password proved by MSCHAPv2 is too"
proved 00$answer > "$R/out" 2>&1
[ $? -ne 0 ] && proved "$(echo $answer | tr 8 9)" > "$R/out" 2>&1
[ $? -eq 1 ]
check $? "  and a wrong answer refused"

# The node itself: its `timeout` stopped would stop nothing.
node=$(ps -o pid= --ppid $owner | tr -d ' ')
kill -STOP "$node"
began=$(date +%s)
given clientPass > "$R/out" 2>&1
status=$?
took=$(($(date +%s) - began))
[ $status -ne 0 ] && [ $took -lt 10 ] && grep -q 'refused login:alice to network: .*answered' "$R/n.log"
check $? "with the owner's host gone nobody is let in, and why is said ($status in $took s)"
CALLING_STATION_ID=$mac NCFG_RUN_DIR=$R/run timeout 12 "$C" login radius certificate "$R/fr/handshake/phone.pem" \
	> "$R/out" 2>&1
check $? "  while a certificate is still decided here ($(head -c 60 "$R/out"))"
L authority list > "$R/list" 2>&1
grep -q '  did not answer lately$' "$R/list" && grep -q 'nobody can log in by a password' "$R/list"
check $? "  and the list says nobody can be asked"
kill -CONT "$node"
n=0
until given clientPass > "$R/out" 2>&1 || [ $n -gt 40 ]; do sleep 1; n=$((n + 1)); done
grep -q '^Tunnel-Private-Group-Id = "10"$' "$R/out"
check $? "back again, it is asked again (after $n)"

# A second authority, which is what `ncfg login authority` advises. Which of
# the two is asked first goes by the name, so each is stopped in turn: a login
# made while the first is gone has to reach the second by itself.
mkdir -m 00700 "$R/p"
timeout -k 5 590 "$F" --fuzznet-dir="$R/p" --socket="$R/p.sock" --no-log-file --udp-port=34301 \
	--fuzznet-service=1 --fuzznet-product=1 > "$R/p.log" 2>&1 &
second=$!
n=0
until [ -S "$R/p.sock" ] || [ $n -gt 40 ]; do sleep 0.5; n=$((n + 1)); done
ask "$R/p.sock" "set setting host net/address 127.0.0.1 34301" > /dev/null
prekey=$(ask "$R/p.sock" 'get prekey' | sed -n 's/^ok \([^ ]*\)$/\1/p')
ask "$R/o.sock" "add peer $prekey delegable" | sed -n 's/^ok \([^ ]*\)$/\1/p' > "$R/card"
ask "$R/p.sock" "add join $R/card 127.0.0.1 34300" > "$R/out"
n=0
until ask "$R/p.sock" status | grep -q '^ok ' || [ $n -gt 60 ]; do sleep 0.5; n=$((n + 1)); done
key=$(echo "$prekey" | cut -c5-68)
ask "$R/o.sock" "grant auth network $key" > "$R/grant"
# From the moment it is named until it decides by itself: it has to be sent the
# passwords first, and somebody with the right one is to notice nothing. Who
# decided is asked of it, since it may ask the first meanwhile.
n=0
asked=0
turned=0
until ask "$R/p.sock" 'ask login network password login:alice clientPass' | grep -q "^ok admit .* $key " ||
	[ $n -gt 130 ]; do
	given clientPass > "$R/out" 2>&1 || turned=$((turned + 1))
	asked=$((asked + 1))
	sleep 1
	n=$((n + 1))
done
[ $n -le 130 ] && [ $asked -gt 0 ] && [ $turned -eq 0 ]
check $? "a second host may check passwords, and turns nobody away meanwhile ($turned of $asked)"
n=0
until [ "$(L authority list 2>/dev/null | grep -c '  answers$')" -eq 2 ] || [ $n -gt 120 ]; do sleep 1; n=$((n + 1)); done
L authority list > "$R/list" 2>&1
[ "$(grep -c '  answers$' "$R/list")" -eq 2 ] && ! grep -q '^the only one' "$R/list"
check $? "  and both are listed as answering"
other=$(ps -o pid= --ppid $second | tr -d ' ')
for gone in "$node" "$other"; do
	kill -STOP "$gone"
	began=$(date +%s)
	given clientPass > "$R/out" 2>&1
	status=$?
	took=$(($(date +%s) - began))
	[ $status -eq 0 ] && [ $took -lt 10 ]
	check $? "  one of them gone, a login reaches the other at once ($status in $took s)"
	kill -CONT "$gone"
	n=0
	until [ "$(L authority list 2>/dev/null | grep -c '  answers$')" -eq 2 ] || [ $n -gt 90 ]; do sleep 1; n=$((n + 1)); done
done

self=$(ask "$S" 'get prekey' | sed -n 's/^ok \(.*\)$/\1/p' | cut -c5-68)
ask "$R/o.sock" "grant auth network $self" > "$R/grant"
grep -q '^ok' "$R/grant"
check $? "the owner makes netcfgd's host an authority ($(head -c 40 "$R/grant"))"
n=0
until L authority list 2>/dev/null | grep -q '  this host$' || [ $n -gt 90 ]; do sleep 1; n=$((n + 1)); done
sleep 5
kill -STOP "$node"
n=0
until given clientPass > "$R/out" 2>&1 || [ $n -gt 20 ]; do sleep 1; n=$((n + 1)); done
grep -q '^Tunnel-Private-Group-Id = "10"$' "$R/out"
check $? "  which then decides by itself, the owner's gone"
kill -CONT "$node"

kill -TERM $daemon $owner $second
wait $daemon $owner $second 2>/dev/null
if [ $failed -ne 0 ]; then
	sed 's/^/  out: /' "$R/out" | head -4
	sed 's/^/  list: /' "$R/list" | head -6
	grep -v 'nftables\|supplicant\|previous configuration' "$R/n.log" | tail -10 | cut -c1-220 | sed 's/^/  log: /'
fi
[ $failed -eq 0 ] && echo "login_relay: all checks passed" || echo "login_relay: some checks FAILED"
exit $failed
CASE
unshare -Urn sh "$R/case.sh" "$here" "$R"
status=$?
[ $status -eq 0 ] && echo "login_relay: all checks passed"
exit $status
