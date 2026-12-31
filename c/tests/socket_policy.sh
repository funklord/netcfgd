#!/bin/sh
# socket_policy.sh -- the control sockets follow the policy in force (10.1147).
# A daemon bound them under a copy taken at its start and judged by it for good:
# on the remote socket a tier taken away was still told by `hello`, which 0092
# forbids, and a tier given was refused until netcfgd was started again. Two
# daemons, one given a tier while it runs and one with a tier taken away, asked
# on the remote socket each time, since the local one lets root do anything and
# a namespace's caller is root. Run by `make test`.
#
# And the socket itself (10.1153): bound when `remote` opens under a running
# daemon, gone with its connections when it closes, tried again where it could not
# be bound, and gone again when the change that opened it is reverted.
#
# HOW IT STOPS: each daemon is under `timeout -k 2 40` (60 for the socket's own) and killed by pid at the
# end of its case; every wait is a count of 0.5 s looks, every ask under
# `timeout`. The directory is mktemp's, checked by shape, and removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
N=$here/netcfgd
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncs.XXXXXX") || exit 1
case "$R" in "$T"/ncs.?*) ;; *) echo "socket_policy: odd scratch $R"; exit 1;; esac
trap 'rm -rf "$R"' EXIT
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
logged() { # as check, for a witness that is netcfgd's log: skipped where it is compiled out
	if [ -n "${NCFG_TEST_NOLOG:-}" ]; then printf '%-72s skipped: logging is compiled out\n' "$2"; else check "$@"; fi
}
if ! unshare -Urn true 2>/dev/null; then
	echo "socket_policy: no user namespaces here, so no daemon can be run apart"
	exit 1
fi

# One daemon, in its namespace: `$1` the case, `$2` the remote block it starts
# with, `$3` the one written while it runs. Writes what `hello` and `hook_list`
# were answered on the remote socket before (`*.before`) and after (`*.after`).
one() {
	d=$R/$1
	mkdir -p "$d/run" "$d/conf"
	printf 'global {\n\tremote {\n\t\t%s\n\t}\n}\n' "$2" > "$d/conf/netcfgd.conf"
	unshare -Urn sh -c '
		d=$2
		ask() { # $1 line: one reply line from the remote socket
			timeout 8 python3 -I -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
s.sendall((sys.argv[2] + \"\n\").encode()); out = b\"\"
while not out.endswith(b\"\n\"):
    got = s.recv(4096)
    if not got: break
    out += got
print(out.decode(errors=\"replace\").strip())
" "$d/run/remote.sock" "$1" 2>&1
		}
		ip link set lo up
		timeout -k 2 40 "$1" --run-dir "$d/run" --config-dir "$d/conf" \
			--no-apply-on-start --fuzznet-dir "" > "$d/log" 2>&1 &
		pid=$!
		n=0
		until ask "{\"request\":\"hello\"}" 2>/dev/null | grep -q "\"response\":\"hello\"" ||
			[ $n -gt 30 ]; do sleep 0.5; n=$((n + 1)); done
		ask "{\"request\":\"hello\"}" > "$d/hello.before"
		ask "{\"request\":\"hook_list\"}" > "$d/hook.before"
		printf "global {\n\tremote {\n\t\t%s\n\t}\n}\n" "$3" > "$d/conf/netcfgd.conf.new"
		mv "$d/conf/netcfgd.conf.new" "$d/conf/netcfgd.conf"
		# The reload is the daemon'"'"'s to notice; asked until the answer moves or
		# the looks run out, and what it says then is the witness.
		n=0
		until ! cmp -s "$d/hello.before" "$d/hello.now" 2>/dev/null && [ -s "$d/hello.now" ] ||
			[ $n -gt 30 ]; do
			sleep 0.5
			ask "{\"request\":\"hello\"}" > "$d/hello.now"
			n=$((n + 1))
		done
		ask "{\"request\":\"hello\"}" > "$d/hello.after"
		ask "{\"request\":\"hook_list\"}" > "$d/hook.after"
		# The same lines from the daemon as it wrote (10.1167), its times aside.
		timeout 10 "${1%/*}/ncfg" log --run-dir "$d/run" > "$d/kept" 2>&1
		kill -TERM $pid 2>/dev/null
		wait $pid 2>/dev/null
	' sh "$N" "$d" "$3"
}

one given 'view = true' 'root = true'
grep -q '"tiers":\["view"\]' "$R/given/hello.before" && grep -q 'not permitted' "$R/given/hook.before"
check $? "bound under remote view, hello says view and an admin request is refused"
grep -q '"tiers":\["view","laptop","admin"\]' "$R/given/hello.after"
check $? "  given root while it runs, hello on the remote socket says admin ($(grep -o "\"tiers\":[^]]*]" "$R/given/hello.after"))"
! grep -q 'not permitted' "$R/given/hook.after" && grep -q '"response"' "$R/given/hook.after"
check $? "  and an admin request is let through ($(cut -c1-60 "$R/given/hook.after"))"

one taken 'root = true' 'view = true'
grep -q '"admin"' "$R/taken/hello.before" && ! grep -q 'not permitted' "$R/taken/hook.before"
check $? "bound under remote root, hello says admin and an admin request goes through"
grep -q '"tiers":\["view"\]' "$R/taken/hello.after"
check $? "  root taken away while it runs, hello no longer says admin ($(grep -o "\"tiers\":[^]]*]" "$R/taken/hello.after"))"
grep -q 'not permitted' "$R/taken/hook.after"
check $? "  and an admin request is refused"
grep -q 'who may ask on .*remote.sock is as the configuration has it now' "$R/taken/log"
logged $? "  and the log says the socket follows it"
grep -q '^20.* \[control\] .*who may ask on .*remote.sock is as the configuration has it now' "$R/taken/kept"
logged $? "  which \`ncfg log\` reads back from the daemon"

# A daemon with no `remote`, which is then opened, closed, opened over something
# in the way, and opened by a change nobody confirms. `watch.py` holds one idle
# connection and one `monitor` stream across the closing and says when each ends.
cat > "$R/watch.py" <<'PY'
import os, socket, sys, time
path, out = sys.argv[1:]
def opened(line):
    s = socket.socket(socket.AF_UNIX); s.settimeout(25); s.connect(path)
    s.sendall(line); return s
idle = opened(b'{"request":"hello"}\n'); idle.recv(4096)
stream = opened(b'{"request":"monitor"}\n'); time.sleep(0.5)
print("holding", flush=True)
def ended(s):
    try:
        while s.recv(4096): pass
        return "ended"
    except ConnectionResetError: return "ended"
    except OSError as e: return "still there: %s" % e
print("idle", ended(idle), flush=True)
print("stream", ended(stream), flush=True)
PY
own() {
	d=$R/own
	mkdir -p "$d/run" "$d/conf"
	printf 'device probe0 {\n\tkind = "dummy"\n}\ninterface probe0 {\n\tconfig = "10.9.9.1/24"\n}\n' \
		> "$d/conf/netcfgd.conf"
	cp "$d/conf/netcfgd.conf" "$d/device"
	unshare -Urn sh -c '
		d=$2; sock=$d/run/remote.sock
		hello() {
			timeout 8 python3 -I -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
s.sendall(b\"{\\\"request\\\":\\\"hello\\\"}\n\"); print(s.recv(4096).decode())
" "$1" 2>&1
		}
		# The interface with it, so that there is something a revert goes back to.
		conf() { cat "$d/device" - > "$d/conf/new"; mv "$d/conf/new" "$d/conf/netcfgd.conf"; }
		until_is() { # $1 looks, then a command: 0 once it succeeds
			n=0; most=$1; shift
			until "$@"; do n=$((n + 1)); [ $n -gt $most ] && return 1; sleep 0.5; done
		}
		absent() { [ ! -e "$sock" ]; }
		blocked() { grep -q "cannot bind.*remote.sock; tried again" "$d/log"; }
		ip link set lo up
		python3 -I -c "import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])" "$sock"
		timeout -k 2 60 "$1" --run-dir "$d/run" --config-dir "$d/conf" \
			--fuzznet-dir "" > "$d/log" 2>&1 &
		pid=$!
		until_is 30 test -S "$d/run/netcfgd.sock"
		sleep 1
		absent && echo yes > "$d/none.at.start"

		printf "global {\n\tremote {\n\t\troot = true\n\t}\n}\n" | conf
		until_is 30 test -S "$sock"
		stat -c %a "$sock" > "$d/mode" 2>&1
		hello "$sock" > "$d/hello.opened"

		python3 -I "$3" "$sock" x > "$d/watch" 2>&1 &
		watch=$!
		until_is 30 grep -q holding "$d/watch"
		printf "global {\n}\n" | conf
		until_is 30 absent && echo yes > "$d/gone"
		wait $watch
		hello "$d/run/netcfgd.sock" > "$d/hello.local"

		mkdir "$sock"
		printf "global {\n\tremote {\n\t\tview = true\n\t}\n}\n" | conf
		until_is 30 blocked
		hello "$d/run/netcfgd.sock" > "$d/hello.blocked"
		sleep 6
		rmdir "$sock"
		until_is 30 test -S "$sock"
		hello "$sock" > "$d/hello.retried"

		printf "global {\n}\n" | conf
		until_is 30 absent
		sed -i "s/9\.1\//9.2\//" "$d/device"
		printf "global {\n\tconfirm = 4\n\tremote {\n\t\troot = true\n\t}\n}\n" | conf
		until_is 30 test -S "$sock"
		hello "$sock" > "$d/hello.window"
		ls "$d/run" > "$d/run.window"
		until_is 40 absent && echo yes > "$d/reverted"
		kill -TERM $pid 2>/dev/null
		wait $pid 2>/dev/null
		echo $? > "$d/code"
	' sh "$N" "$d" "$R/watch.py"
}
own
O=$R/own
[ -s "$O/none.at.start" ]
check $? "with no remote there is no remote socket, one left behind removed"
grep -q '"tiers":\["view","laptop","admin"\]' "$O/hello.opened"
check $? "  remote opened while it runs, the socket is there and says admin"
[ "$(cat "$O/mode")" = 600 ]
check $? "  and is root's alone, no agent being named ($(cat "$O/mode"))"
[ -s "$O/gone" ]
check $? "remote closed while it runs, the socket is gone"
grep -q 'idle ended' "$O/watch"
check $? "  and a connection held on it ends ($(grep idle "$O/watch"))"
grep -q 'stream ended' "$O/watch"
check $? "  and an event stream asked for on it ends ($(grep stream "$O/watch"))"
grep -q '"response":"hello"' "$O/hello.local"
check $? "  and this machine's own socket answers as before"
grep -q '"response":"hello"' "$O/hello.blocked"
check $? "with something in the socket's way, the daemon goes on"
[ "$(grep -c 'cannot bind.*remote.sock; tried again' "$O/log")" = 1 ]
logged $? "  and says so once"
grep -q '"tiers":\["view"\]' "$O/hello.retried"
check $? "  and binds it when the way is clear"
grep -q '"admin"' "$O/hello.window" && [ -s "$O/reverted" ]
check $? "opened by a change nobody confirms, the revert closes it"

if [ $failed -ne 0 ]; then
	for c in given taken own; do echo "== $c log"; tail -40 "$R/$c/log"; done
fi
exit $failed
