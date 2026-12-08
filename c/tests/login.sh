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
# under `timeout 10`, and the daemon under `timeout -k 5 60`. The directory is
# mktemp's, checked by shape, and removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
N=$here/netcfgd
C=$here/ncfg
R=$(mktemp -d /tmp/ncl.XXXXXX) || exit 1
case "$R" in /tmp/ncl.?*) ;; *) echo "login: odd scratch $R"; exit 1;; esac
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
L() { NCFG_RUN_DIR="$R/run" timeout 10 "$C" login "$@"; }

mkdir "$R/run" "$R/conf"
: > "$R/conf/netcfgd.conf"
timeout -k 5 60 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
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
