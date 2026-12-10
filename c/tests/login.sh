#!/bin/sh
# login.sh -- `ncfg login` against the daemon's own fuzznet node (project.md
# 10.954). Run by `make test` against the program the build made; needs no
# privilege, since fuzznet answers the node's own user and that is whoever
# runs this.
#
# Each check with what makes it mean something:
#   - add, password and list keep two logins, one with `vlan=10`;
#   - `check` refuses the wrong password -- the control -- and admits the right
#     one with the login's attributes;
#   - `radius`, FreeRADIUS's `exec` program, reads the name and password from
#     the environment (quoted as `shell_escape` quotes them, and bare), prints
#     the three tunnel attributes for vlan=10 and exits 0; exits 1 for the
#     wrong password and for a login with no password; 2 when no node answers;
#   - `remove` takes a login with a password and one without, and the removed
#     one is refused after;
#   - a password never reaches the node's log.
#
# HOW IT STOPS: every wait is bounded (50 looks of 0.2 s), each client call is
# under `timeout 10`, and the daemon under `timeout -k 5 120`. The directory is
# mktemp's, checked by shape, and removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
N=$here/netcfgd
C=$here/ncfg
# In memory where there is room for it: a node syncs its store as it writes, and
# on a disk others keep busy one sync took 1.4 s and these waits ran out.
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncl.XXXXXX") || exit 1
case "$R" in "$T"/ncl.?*) ;; *) echo "login: odd scratch $R"; exit 1;; esac
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
L() { NCFG_RUN_DIR="$R/run" timeout 10 "$C" login "$@"; }

mkdir "$R/run" "$R/conf"
: > "$R/conf/netcfgd.conf"
timeout -k 5 120 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	> "$R/log" 2>&1 &
pid=$!
n=0
until [ -S "$R/run/fuzznet.sock" ] || [ $n -gt 50 ]; do sleep 0.2; n=$((n + 1)); done
[ -S "$R/run/fuzznet.sock" ]
check $? "the daemon's fuzznet node is up"

L add alice vlan=10 > "$R/out" 2>&1 && printf 'wonder land\n' | L password alice > "$R/out" 2>&1 &&
	L add bob > "$R/out" 2>&1
check $? "add and password keep alice (vlan=10) and bob"
L list > "$R/list" 2>&1 && grep -q '^login:alice  *vlan=10$' "$R/list" &&
	grep -q '^login:bob  *-$' "$R/list"
check $? "  and list shows both, alice with her attribute"
L add carol vlan=4095 > "$R/out" 2>&1
[ $? -ne 0 ] && grep -q 'vlan=N' "$R/out"
check $? "  a VLAN past 4094 is refused, naming the attribute"

printf 'wonderland\n' | L check alice > "$R/out" 2>&1
[ $? -ne 0 ] && grep -q 'refused: wrong password' "$R/out"
check $? "check refuses the wrong password"
printf 'wonder land\n' | L check alice > "$R/out" 2>&1 &&
	grep -q 'login:alice would be admitted, from kept, with vlan=10' "$R/out"
check $? "  and admits the right one, with its attributes"

NCFG_RUN_DIR="$R/run" USER_NAME='"alice"' USER_PASSWORD='"wonder land"' timeout 10 "$C" login radius \
	> "$R/out" 2>&1
[ $? -eq 0 ] && grep -q '^Tunnel-Type = VLAN$' "$R/out" && grep -q '^Tunnel-Medium-Type = IEEE-802$' "$R/out" &&
	grep -q '^Tunnel-Private-Group-Id = "10"$' "$R/out"
check $? "radius admits a quoted name and password, with the VLAN's attributes"
NCFG_RUN_DIR="$R/run" USER_NAME=alice USER_PASSWORD='wonder land' timeout 10 "$C" login radius \
	> /dev/null 2>&1
check $? "  and the same unquoted"
NCFG_RUN_DIR="$R/run" USER_NAME=alice USER_PASSWORD=wonderland timeout 10 "$C" login radius \
	> "$R/out" 2>&1
[ $? -eq 1 ] && [ ! -s "$R/out" ]
check $? "  exits 1 for the wrong password, printing nothing"
NCFG_RUN_DIR="$R/run" USER_NAME=bob USER_PASSWORD=x timeout 10 "$C" login radius > /dev/null 2>&1
[ $? -eq 1 ]
check $? "  and for a login with no password"
NCFG_RUN_DIR="$R/nowhere" USER_NAME=alice USER_PASSWORD=x timeout 10 "$C" login radius \
	> /dev/null 2>&1
[ $? -eq 2 ]
check $? "  and 2 when no node answers"

L remove alice > "$R/out" 2>&1 && L remove bob > "$R/out" 2>&1
check $? "remove takes a login with a password and one without"
printf 'wonder land\n' | L check alice > "$R/out" 2>&1
[ $? -ne 0 ] && grep -q 'no login for that principal' "$R/out"
check $? "  and the removed login is refused"
L list > "$R/list" 2>&1 && grep -q '^nobody may log in' "$R/list"
check $? "  and the list is empty"
# ---- by certificate: whose one is, by the SHA-256 of its bytes ----
b64() { printf '%s' "$1" | base64; }
printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(b64 'the phone, der')" > "$R/phone.pem"
printf -- 'Bag Attributes\n-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(b64 'a laptop der')" > "$R/laptop.pem"
printf -- '-----BEGIN CERTIFICATE-----\n%s\n' "$(b64 'cut short')" > "$R/cut.pem"
phone=$(printf '%s' 'the phone, der' | sha256sum | cut -d' ' -f1)
laptop=$(printf '%s' 'a laptop der' | sha256sum | cut -d' ' -f1)
L add dana vlan=30 > "$R/out" 2>&1 && L certificate add dana "$R/phone.pem" "dana's phone" > "$R/out" 2>&1 &&
	L certificate add dana "$R/laptop.pem" > "$R/out" 2>&1 && L certificate list > "$R/list" 2>&1 &&
	grep -q "^$phone  login:dana  *dana's phone\$" "$R/list" && grep -q "^$laptop  login:dana  *-\$" "$R/list"
check $? "two devices' certificates are dana's, by what sha256sum says of them"
! L certificate add dana "$R/cut.pem" > "$R/out" 2>&1 && grep -q 'holds no certificate' "$R/out"
check $? "  one cut short is refused"
echo dana > "$R/dana"
mkdir -p "$R/tls/handshake" && cp "$R/phone.pem" "$R/laptop.pem" "$R/tls/handshake"
radius() { NCFG_RUN_DIR="$R/run" CALLING_STATION_ID='"02-00-00-00-01-0A"' timeout 10 "$C" login radius "$@"; }
radius certificate "$R/tls/handshake/phone.pem" > "$R/out" 2>&1 && radius certified "$R/tls" 02-00-00-00-01-0A > "$R/out" 2>&1 &&
	grep -q '^User-Name = "dana"$' "$R/out" && grep -q '^Tunnel-Private-Group-Id = "30"$' "$R/out"
check $? "FreeRADIUS's two calls admit the phone, as dana, into her VLAN"
radius certified "$R/tls" 02-00-00-00-01-0A > "$R/out" 2>&1
[ $? -eq 2 ] && [ ! -s "$R/tls/handshake/carrying-02000000010a" ]
check $? "  and the verdict is used once"
[ "$(sed -n 3p "$R/tls/handshake/admitted-02000000010a")" = "$phone" ]
check $? "  leaving which certificate it was for the daemon"
L password dana < "$R/dana" > "$R/out" 2>&1
USER_NAME=dana USER_PASSWORD=dana radius password "$R/tls" 02-00-00-00-01-0A > "$R/out" 2>&1 && [ ! -e "$R/tls/handshake/admitted-02000000010a" ]
check $? "  and a login by password after it leaves none"
radius certificate "$R/tls/handshake/laptop.pem" > "$R/out" 2>&1 && L certificate remove "$phone" > "$R/out" 2>&1
radius certificate "$R/tls/handshake/phone.pem" > "$R/out" 2>&1
refused=$?
! radius certified "$R/tls" 02-00-00-00-01-0A > "$R/out" 2>&1 && [ "$refused" -eq 1 ] && [ ! -s "$R/tls/handshake/carrying-02000000010a" ]
check $? "a certificate taken away is refused, and leaves no earlier verdict behind it"
radius certificate "$R/tls/handshake/laptop.pem" > "$R/out" 2>&1
check $? "  and the person's other device is not"
L remove dana > "$R/out" 2>&1 && L add dana > "$R/out" 2>&1 && L certificate list > "$R/list" 2>&1 &&
	grep -q '^no certificate' "$R/list"
check $? "somebody removed and added again has none of their old certificates"
L remove dana > /dev/null 2>&1
# Somebody who also logs in to something else keeps what they log in with:
# the password is theirs there too.
ask() { # $1 one request to the node, as fuzznet spells it
	timeout 10 python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n"); print(s.recv(4096).decode().strip())' "$R/run/fuzznet.sock" "$1"
}
L add erin > "$R/out" 2>&1 && printf 'her own\n' | L password erin > "$R/out" 2>&1 &&
	[ "$(ask 'set login printers login:erin')" = ok ] && L remove erin > "$R/out" 2>&1 &&
	ask 'ask login printers password login:erin her%20own' > "$R/out" 2>&1 && grep -q '^ok admit ' "$R/out"
check $? "somebody removed here still logs in to the printers"
printf 'her own\n' | L check erin > "$R/out" 2>&1
[ $? -ne 0 ] && grep -q 'no login for that principal' "$R/out"
check $? "  and not to this network"
[ "$(ask 'remove login printers login:erin')" = ok ] && L add erin > "$R/out" 2>&1
printf 'her own\n' | L check erin > "$R/out" 2>&1
[ $? -ne 0 ] && grep -q 'no password' "$R/out"
check $? "  and, gone from both and added again, has no password"
L remove erin > /dev/null 2>&1
# However fast it is asked: fuzznet held a setting written more than four times
# in a row for a second, and a login's removal with it, having said ok.
for v in 1 2 3 4 5 6; do ask "set login network login:finn vlan=$v" > "$R/out"; done
printf 'for now\n' | L password finn > "$R/out" 2>&1 && L remove finn > "$R/out" 2>&1 &&
	ask 'ask login network password login:finn for%20now' > "$R/out" 2>&1 &&
	grep -q '^ok refuse no%20login' "$R/out"
check $? "somebody changed six times and removed is refused at once"
sleep 2
L add finn > "$R/out" 2>&1 && ask 'ask login network password login:finn for%20now' > "$R/out" 2>&1 &&
	grep -q '^ok refuse no%20password' "$R/out"
check $? "  and their password did not outlive them"
L remove finn > /dev/null 2>&1
# A flood at one host is told to wait (fuzznet cf9a6407): a check costs a tenth
# of a second, and whoever decides spends only a share of each second on one
# asker. Somebody with the right password waits it out rather than be refused.
L add gail > "$R/out" 2>&1 && printf 'her own\n' | L password gail > "$R/out" 2>&1
n=0
while [ $n -lt 40 ] && ! grep -q '^ok busy' "$R/busy" 2>/dev/null; do
	ask "ask login network password login:nobody-$n guess" >> "$R/busy"
	n=$((n + 1))
done
grep -q '^ok busy [1-9]' "$R/busy"
check $? "a flood of made-up names is told to wait, after $n"
printf 'her own\n' | L check gail > "$R/out" 2>&1 && grep -q 'would be admitted' "$R/out"
check $? "  and somebody with the right password is admitted in the middle of it"
L remove gail > /dev/null 2>&1
# Proved by MSCHAPv2 (10.962), by RFC 2759's own example in its section 9.2:
# the password clientPass, its challenge, its answer, and the 16 bytes that
# answer to it.
ask 'get setting estate auth/method/network' > "$R/out"; grep -q '^ok .*mschap$' "$R/out"
check $? "adding a login let the estate's networks take a password proved by MSCHAPv2"
L add harry vlan=40 > "$R/out" 2>&1 && printf 'clientPass\n' | L password harry > "$R/out" 2>&1
answer=82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF
mac=02-00-00-00-01-0B
timeout 10 "$C" login radius challenge "$R/tls" $mac user=harry D02E4386BCE91226 $answer --run-dir "$R/run" > "$R/out" 2>&1
[ $? -eq 0 ] && [ "$(tr a-f A-F < "$R/out")" = "NT_KEY: 41C00C584BD2D91C4017A2A12FA59F3F" ]
check $? "RFC 2759's answer is right, and the key back is the RFC's"
timeout 10 "$C" login radius challenged "$R/tls" $mac --run-dir "$R/run" > "$R/out" 2>&1 &&
	grep -q '^User-Name = "harry"$' "$R/out" && grep -q '^Tunnel-Private-Group-Id = "40"$' "$R/out"
check $? "  and the end of the login says who, and their VLAN"
timeout 10 "$C" login radius challenged "$R/tls" $mac --run-dir "$R/run" > "$R/out" 2>&1
[ $? -eq 2 ]
check $? "  once"
timeout 10 "$C" login radius challenge "$R/tls" $mac user=harry D02E4386BCE91227 $answer --run-dir "$R/run" > "$R/out" 2>&1
[ $? -eq 1 ] && [ ! -s "$R/out" ] && [ ! -e "$R/tls/handshake/carrying-02000000010b" ]
check $? "  the same answer to another challenge is refused, leaving nothing"
timeout 10 "$C" login radius challenge "$R/tls" $mac user=--help D02E4386BCE91226 $answer --run-dir "$R/run" > "$R/out" 2>&1
[ $? -eq 1 ] && [ ! -s "$R/out" ]
check $? "  and a name that looks like an option is only a name"
L remove harry > /dev/null 2>&1
ask 'set setting estate auth/method/network -' > /dev/null; L add ivan > /dev/null 2>&1
ask 'get setting estate auth/method/network' > "$R/out"; ! grep -q 'mschap' "$R/out"
check $? "  and an estate that says otherwise is left saying it"
L remove ivan > /dev/null 2>&1
L authority list > "$R/list" 2>&1 && grep -q '^[0-9a-f]*  this host$' "$R/list" && grep -q '^the only one' "$R/list"
check $? "this host is who checks passwords, and the list says it is alone"
# More than one reply holds: fuzznet's is 1024 bytes, so these are pages.
n=0
while [ $n -lt 60 ]; do
	L add "person-$n" "vlan=$((n + 1))" > "$R/out" 2>&1 || break
	n=$((n + 1))
done
L list > "$R/list" 2>&1
got=$(grep -c '^login:person-[0-9]*  *vlan=[0-9]*$' "$R/list")
[ "$n" -eq 60 ] && [ "$got" -eq 60 ] && [ "$(sort -u "$R/list" | wc -l)" -eq 61 ]
check $? "sixty logins are listed whole and once each, page by page ($got of $n)"
# And whole while somebody is being added and removed ahead of them, which
# would move every later page by one, were they asked for by number.
( n=0; while [ $n -lt 40 ]; do L add aaron; L remove aaron; n=$((n + 1)); done ) > /dev/null 2>&1 &
busy=$!
n=0
short=0
while [ $n -lt 25 ]; do
	L list > "$R/list" 2>&1 && [ "$(grep -c '^login:person-' "$R/list")" -eq 60 ] || short=$((short + 1))
	n=$((n + 1))
done
wait $busy
[ $short -eq 0 ]
check $? "  and never short while another comes and goes ($short of $n)"
! grep -q 'wonder' "$R/log"
check $? "no password reached the daemon's log"

kill -TERM $pid
wait $pid
if [ $failed -ne 0 ]; then
	sed 's/^/  out: /' "$R/out"
	grep -v 'nftables\|supplicant\|previous configuration' "$R/log" | tail -12 | sed 's/^/  log: /'
fi
rm -rf "$R"
[ $failed -eq 0 ] && echo "login: all checks passed" || echo "login: some checks FAILED"
exit $failed
