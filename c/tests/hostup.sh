#!/bin/sh
# hostup.sh -- fuzznet's holds through this machine's netcfgd (project.md
# 10.1022): `ncfg hold`, `ncfg holds`, `ncfg release`, `ncfg turn-on` and
# `ncfg turn-off`, which a local user who
# is no estate member reaches through the root daemon. Run by `make test`.
#
# In a user namespace the caller is uid 0 there, so this is root's path; who
# else may hold is authorize's, and the procedure's own refusals are said here.
#
# HOW IT STOPS: the whole of it runs in one network namespace under `timeout -k
# 2 120`; the daemon is under a timeout of its own and killed by pid; waits are
# counts of 0.5 s looks. The directory is mktemp's, checked by shape, and
# removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
if [ "$1" != inside ]; then
	if ! unshare -Urn true 2>/dev/null; then
		echo "hostup: no user namespaces here, so nothing was looked at"
		exit 1
	fi
	exec timeout -k 2 120 unshare -Urn sh "$0" inside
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
logged() { # as check, for a witness that is netcfgd's log: skipped where it is compiled out
	if [ -n "${NCFG_TEST_NOLOG:-}" ]; then printf '%-72s skipped: logging is compiled out\n' "$2"; else check "$@"; fi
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
printf 'global {\n\tcontrol {\n\t\tuser nobody { tier = "laptop"; estate = true }\n\t\tuser daemon { tier = "admin"; estate = true }\n\t}\n}\n' \
	> "$R/conf/netcfgd.conf"
printf 'device dum0 {\n\tethtool { wol = "g" }\n}\n' > "$R/conf/conf.d/wake.conf"
# And how the estate switches it off (10.1096): an idle time, and a command
# that does nothing, since a test machine is not to go off.
printf 'global {\n\tnode {\n\t\tidle_off = 3600\n\t\tswitch_off = "/bin/true"\n\t}\n}\n' \
	> "$R/conf/conf.d/node.conf"
timeout -k 2 110 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$R/daemon.log" 2>&1 &
daemon=$!
pids="$pids $daemon"
n=0
until [ -S "$R/run/fuzznet.sock" ] || [ $n -gt 20 ]; do sleep 0.5; n=$((n + 1)); done

timeout 5 "$C" holds self --run-dir "$R/run" > "$R/idle" 2>&1
[ $? -eq 0 ] && grep -q '^self: nothing holds it' "$R/idle"
check $? "an unheld machine reads idle ($(head -c 40 "$R/idle"))"

timeout 5 "$C" hold self 5 backup --run-dir "$R/run" > "$R/hold" 2>&1
check $? "\`ncfg hold self 5 backup\` writes a hold ($(head -c 40 "$R/hold"))"
timeout 5 "$C" holds self --run-dir "$R/run" > "$R/held" 2>&1
[ $? -eq 0 ] && grep -q '^self: held until .*by 1 hold;' "$R/held"
check $? "  and the machine reads held"
timeout 5 "$C" holds --json --run-dir "$R/run" > "$R/list" 2>&1
[ $? -eq 0 ] && grep -q '"tag":"[a-z0-9-]*_backup"' "$R/list" && grep -q '"for":300' "$R/list"
check $? "  and the list names whose and why, for 300 s, as JSON"
timeout 5 "$C" holds --run-dir "$R/run" > "$R/said" 2>&1
[ $? -eq 0 ] && grep -q ' held by [^ ]* as [a-z0-9-]*_backup until ' "$R/said"
check $? "  and says it, one hold a line"

timeout 5 "$C" release self backup --run-dir "$R/run" > "$R/release" 2>&1
check $? "\`ncfg release self backup\` lets it go"
timeout 5 "$C" holds self --run-dir "$R/run" > "$R/after" 2>&1
grep -q '^self: nothing holds it' "$R/after"
check $? "  and the machine reads idle again"

# fuzznet's switch (its sec 1827): on keeps a machine on, no hold; off hands it
# back to its holds -- under one it is kept up and says so. No --switch-off is
# given, so nothing here can switch the machine the test runs on off.
timeout 5 "$C" turn-on self --run-dir "$R/run" > "$R/on" 2>&1
check $? "\`ncfg turn-on self\` is taken ($(head -c 40 "$R/on"))"
timeout 5 "$C" hold self 5 backup --run-dir "$R/run" > /dev/null 2>&1
timeout 5 "$C" turn-off self --run-dir "$R/run" > "$R/off" 2>&1
[ $? -eq 0 ] && grep -q '^ok held 1' "$R/off"
check $? "\`ncfg turn-off self\` under a hold is answered held ($(head -c 40 "$R/off"))"
timeout 5 "$C" release self backup --run-dir "$R/run" > /dev/null 2>&1
timeout 5 "$C" turn-off self extra --run-dir "$R/run" > /dev/null 2>&1
[ $? -ne 0 ]
check $? "\`turn-off\` takes one machine and nothing more"

timeout 5 "$C" hold self 0 --run-dir "$R/run" > /dev/null 2>&1
[ $? -ne 0 ]
check $? "a hold of no minutes is refused"
timeout 5 "$C" hold 'a b' 5 --run-dir "$R/run" > /dev/null 2>&1
[ $? -ne 0 ]
check $? "and a machine that is not one word"

# Reading elsewhere is any estate grant's; changing elsewhere an admin's
# (10.1023), since the far host judges this node's key, not the user.
grep -q 'local/permit-at/askview`: local:nobody=x local:daemon=x' "$R/daemon.log" &&
	grep -q 'local/permit-at/status`: local:nobody=x local:daemon=x' "$R/daemon.log" &&
	grep -q 'local/permit-at/events`: local:nobody=x local:daemon=x' "$R/daemon.log"
logged $? "a grant with the estate may read at another host, by fuzznet's permit-at"
grep -q 'local/permit-at/ask`: local:daemon=x$' "$R/daemon.log" &&
	grep -q 'local/permit-at/askpart`: local:daemon=x$' "$R/daemon.log" &&
	grep -q 'local/permit-at/do`: local:daemon=x$' "$R/daemon.log"
logged $? "  and only an admin's may change anything there"
grep -q 'local/permit/hostup`: .*local:nobody=x' "$R/daemon.log"
logged $? "  and the grant's user may call hostup here"
grep -q 'host/wake`: lan 02:00:00:00:00:42' "$R/daemon.log"
logged $? "a link set to wake on the magic packet tells the estate how to wake this one"
grep -q 'host/idle-off`: 3600' "$R/daemon.log"
logged $? "\`node { idle_off }\` is the host's idle time in the estate"
grep -q 'fuzznet runs `/bin/true` once nothing holds it' "$R/daemon.log" &&
	! grep -q 'no --switch-off= was given' "$R/daemon.log"
logged $? "  and its \`switch_off\` the command the node was started with"
# Taken out of the file, the idle time netcfgd wrote is taken back; a command
# changed is said to wait for a restart, as fuzznet reads it only at its start.
printf 'global {\n\tnode {\n\t\tswitch_off = "/bin/false"\n\t}\n}\n' > "$R/conf/conf.d/node.conf"
n=0
until grep -q 'host/idle-off`: cleared' "$R/daemon.log" || [ $n -gt 30 ]; do sleep 0.5; n=$((n + 1)); done
grep -q 'host/idle-off`: cleared' "$R/daemon.log"
logged $? "  taken out of the file, the idle time is taken back"
grep -q 'switch_off }. changed, and the node keeps' "$R/daemon.log"
logged $? "  and a changed command is said to wait for a restart"

# The estate's named files (10.1027): a list's file in the named directory
# subscribes this host to that name, and a list no longer naming it lets it go.
setting() {
	timeout 8 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
s.sendall(("get setting host " + sys.argv[2] + "\n").encode()); out = b""
while not out.endswith(b"\n"):
    b = s.recv(4096)
    if not b: break
    out += b
print(out.decode(errors="replace").strip())' "$R/run/fuzznet.sock" "$1" 2>&1
}
printf 'host_list "ads" {\n\tfile = ["/var/lib/netcfgd/named/ads"]\n}\n' > "$R/conf/conf.d/named.conf"
n=0
until setting named/ads | grep -q '/var/lib/netcfgd/named/ads' || [ $n -gt 40 ]; do sleep 0.5; n=$((n + 1)); done
setting named/ads | grep -q '/var/lib/netcfgd/named/ads'
check $? "a host list's file in the named directory subscribes this host to it"
rm -f "$R/conf/conf.d/named.conf"
n=0
while ! setting named/ads | grep -q 'absent' && [ $n -le 40 ]; do sleep 0.5; n=$((n + 1)); done
setting named/ads | grep -q 'absent'
check $? "  and once no list names it, it is let go ($(setting named/ads | cut -c1-30))"

# The estate's alarms (10.1024): a configuration that does not compile is
# raised as `netcfgd.config` in fuzznet's own list, and cleared once mended.
alarms() {
	timeout 8 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
s.sendall(b"list alarm\n"); out = b""
while not out.endswith(b"\n"):
    b = s.recv(65536)
    if not b: break
    out += b
print(out.decode(errors="replace").strip())' "$R/run/fuzznet.sock" 2>&1
}
printf 'devise dum0 {\n}\n' > "$R/conf/conf.d/broken.conf"
n=0
until alarms | grep -q 'netcfgd.config' || [ $n -gt 50 ]; do sleep 0.5; n=$((n + 1)); done
alarms | grep -q 'netcfgd.config'
check $? "a configuration that does not compile is the estate's alarm netcfgd.config"
# The same through this machine's netcfgd, for a user who is no node user
# (10.1026): listed a line each, and marked seen, which clears nothing.
timeout 10 "$C" alarms --run-dir "$R/run" > "$R/alarms.cli" 2>&1
grep -q '^[0-9a-f]\{16\} error netcfgd.config unseen: the configuration does not compile' \
	"$R/alarms.cli"
check $? "\`ncfg alarms\` lists it ($(grep netcfgd "$R/alarms.cli" | cut -c1-50))"
timeout 10 "$C" alarms --json --run-dir "$R/run" 2>/dev/null | python3 -I -c 'import json, sys
rows = [r for r in json.load(sys.stdin) if r["subject"] == "netcfgd.config"]
sys.exit(0 if rows and rows[0]["level"] == "error" and rows[0]["seen"] is False and rows[0]["since_ms"] > 0 and rows[0]["text"] else 1)'
check $? "  and as JSON, for a program"
raiser=$(sed -n 's/^\([0-9a-f]\{16\}\) error netcfgd.config .*/\1/p' "$R/alarms.cli")
timeout 10 "$C" alarms seen "$raiser" netcfgd.config --run-dir "$R/run" > /dev/null 2>&1 &&
	timeout 10 "$C" alarms --run-dir "$R/run" 2>&1 | grep -q ' netcfgd.config seen: '
check $? "  and \`ncfg alarms seen\` marks it seen, still standing"
# A dozen of them, whose spaces are escaped twice on the way: more than one answer holds.
python3 -I -c '
import socket, sys
for i in range(12):
    s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
    s.sendall(b"add alarm test.many%d warning this is number %d of a good many things wrong at once\n" % (i, i)); s.recv(4096)
' "$R/run/fuzznet.sock"
timeout 20 "$C" alarms --run-dir "$R/run" > "$R/alarms.many" 2>&1
check $? "a dozen alarms are listed too ($(head -1 "$R/alarms.many" | cut -c1-60))"
[ "$(grep -c 'test.many[0-9]* .*number [0-9]* of a good many things wrong at once$' "$R/alarms.many")" = 12 ] &&
	[ "$(sort -u "$R/alarms.many" | wc -l)" = "$(wc -l < "$R/alarms.many")" ]
check $? "  every one, whole and once"
python3 -I -c '
import socket, sys
for i in range(12):
    s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
    s.sendall(b"remove alarm test.many%d\n" % i); s.recv(4096)
' "$R/run/fuzznet.sock"
rm -f "$R/conf/conf.d/broken.conf"
n=0
while alarms | grep -q 'netcfgd.config' && [ $n -le 50 ]; do sleep 0.5; n=$((n + 1)); done
alarms > "$R/alarms.after"
grep -q '^ok' "$R/alarms.after" && ! grep -q 'netcfgd.config' "$R/alarms.after"
check $? "  and mended, it is cleared ($(head -c 40 "$R/alarms.after"))"

# One an earlier run subscribed and no list names now (10.1027): netcfgd's by
# its path, so the next start lets it go; one elsewhere is a person's.
python3 -I -c '
import socket, sys
for line in sys.argv[2:]:
    s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
    s.sendall((line + "\n").encode()); s.recv(4096)' "$R/run/fuzznet.sock" \
	"set setting host named/stale /var/lib/netcfgd/named/stale" \
	"set setting host named/mine /srv/mine" > /dev/null 2>&1
kill -TERM "$daemon" 2>/dev/null
wait "$daemon" 2>/dev/null
timeout -k 2 40 "$N" --run-dir "$R/run" --config-dir "$R/conf" --no-apply-on-start \
	--fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$R/daemon2.log" 2>&1 &
daemon=$!
pids="$pids $daemon"
n=0
until setting named/stale | grep -q 'absent' || [ $n -gt 50 ]; do sleep 0.5; n=$((n + 1)); done
setting named/stale | grep -q 'absent' && setting named/mine | grep -q '/srv/mine'
check $? "a subscription an earlier run left is let go, a person's kept"
# fuzznet answers a setting percent-escaped: `lan%2002:...`. Compared raw, the
# wake address the last run set read as somebody else's after a restart and was
# never updated again (dl180g6-03, 2026-12-14).
grep -q 'host/wake` is .*not netcfgd' "$R/daemon2.log"
[ $? -ne 0 ]
check $? "after a restart the wake address it set is still its own"

kill -TERM "$daemon" 2>/dev/null
wait "$daemon" 2>/dev/null
[ $failed -ne 0 ] && grep -E "permit|control|error|alarm|reload|compile" "$R/daemon.log" | head -30
exit $failed
