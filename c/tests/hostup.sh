#!/bin/sh
# hostup.sh -- fuzznet's holds through this machine's netcfgd (project.md
# 10.1022): `ncfg hold`, `ncfg holds` and `ncfg release`, which a local user who
# is no estate member reaches through the root daemon. Run by `make test`.
#
# In a user namespace the caller is uid 0 there, so this is root's path; who
# else may hold is authorize's, and the procedure's own refusals are said here.
#
# HOW IT STOPS: the whole of it runs in one network namespace under `timeout -k
# 2 60`; the daemon is under a timeout of its own and killed by pid; waits are
# counts of 0.5 s looks. The directory is mktemp's, checked by shape, and
# removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
if [ "$1" != inside ]; then
	if ! unshare -Urn true 2>/dev/null; then
		echo "hostup: no user namespaces here, so nothing was looked at"
		exit 1
	fi
	exec timeout -k 2 60 unshare -Urn sh "$0" inside
fi
N=$here/netcfgd
C=$here/ncfg
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "hostup: odd scratch $R"; exit 1;; esac
pids=
trap 'kill -KILL $pids 2>/dev/null; rm -rf "$R"' EXIT
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
ip link set lo up

mkdir -p "$R/a" "$R/run" "$R/conf/conf.d"
chmod 700 "$R/a"
# A user whose grant says `estate`: fuzznet is told that one may call at
# another host through this node, and nobody else (0347).
# And a link set to wake on the magic packet, whose address the estate is
# then told as this machine's way to be woken.
ip link add dum0 type dummy
ip link set dum0 address 02:00:00:00:00:42
printf 'global {\n\tcontrol {\n\t\tuser nobody { tier = "laptop"; estate = true }\n\t}\n}\n' \
	> "$R/conf/netcfgd.conf"
printf 'device dum0 {\n\tethtool { wol = "g" }\n}\n' > "$R/conf/conf.d/wake.conf"
timeout -k 2 50 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$R/daemon.log" 2>&1 &
daemon=$!
pids="$pids $daemon"
n=0
until [ -S "$R/run/fuzznet.sock" ] || [ $n -gt 20 ]; do sleep 0.5; n=$((n + 1)); done

timeout 5 "$C" holds self --run-dir "$R/run" > "$R/idle" 2>&1
[ $? -eq 0 ] && grep -q '^ok idle' "$R/idle"
check $? "an unheld machine reads idle ($(head -c 40 "$R/idle"))"

timeout 5 "$C" hold self 5 backup --run-dir "$R/run" > "$R/hold" 2>&1
check $? "\`ncfg hold self 5 backup\` writes a hold ($(head -c 40 "$R/hold"))"
timeout 5 "$C" holds self --run-dir "$R/run" > "$R/held" 2>&1
[ $? -eq 0 ] && grep -q '^ok held' "$R/held"
check $? "  and the machine reads held"
timeout 5 "$C" holds --run-dir "$R/run" > "$R/list" 2>&1
[ $? -eq 0 ] && grep -q '_backup,' "$R/list" && grep -q ',300,' "$R/list"
check $? "  and the list names whose and why, for 300 s"

timeout 5 "$C" release self backup --run-dir "$R/run" > "$R/release" 2>&1
check $? "\`ncfg release self backup\` lets it go"
timeout 5 "$C" holds self --run-dir "$R/run" > "$R/after" 2>&1
grep -q '^ok idle' "$R/after"
check $? "  and the machine reads idle again"

timeout 5 "$C" hold self 0 --run-dir "$R/run" > /dev/null 2>&1
[ $? -ne 0 ]
check $? "a hold of no minutes is refused"
timeout 5 "$C" hold 'a b' 5 --run-dir "$R/run" > /dev/null 2>&1
[ $? -ne 0 ]
check $? "and a machine that is not one word"

grep -q 'local/permit-at/ask`: local:nobody=x' "$R/daemon.log"
check $? "a grant with the estate may call at another host, by fuzznet's permit-at"
grep -q 'local/permit/hostup`: .*local:nobody=x' "$R/daemon.log"
check $? "  and the grant's user may call hostup here"
grep -q 'host/wake`: lan 02:00:00:00:00:42' "$R/daemon.log"
check $? "a link set to wake on the magic packet tells the estate how to wake this one"

kill -TERM "$daemon" 2>/dev/null
wait "$daemon" 2>/dev/null
[ $failed -ne 0 ] && grep -E "permit|control|error" "$R/daemon.log" | head -20
exit $failed
