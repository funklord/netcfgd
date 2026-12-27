#!/bin/sh
# node_wide.sh -- another host's status is one call, wide, and a host from
# before is still read (project.md 10.1137, fuzznet sec 2082). Run by `make test`.
#
# A host with links enough for a status past 7 KB, and this user's own host
# (`ncfg host`) joined to its estate. The host logs each call of a procedure, at
# debug, as read whole or escaped onto a line, and that is what is counted:
# `ncfg status --at` is one call read whole; the same status paged in text, as
# `rrpc status at HOST FROM`, is a call a kilobyte, the count before.
#
# **A host from before**: the netcfgd installed here (`NCFG_OLD_NETCFGD`, else
# /usr/sbin/netcfgd), where it is one -- its fuzznet knows no wide answer, which
# its own words say. It serves the store first, and `ncfg status --at` must read
# it whole, the user's host saying it asked the old way; the new host then takes
# the same store, as an upgrade does. Where there is no such program -- once every
# machine runs a netcfgd past 0.97 -- the case is said loudly to be unlooked at.
#
# Then eight threads read it at once, as the window's pool does: tests/threads_at,
# or the program NCFG_THREADS_AT names (`make tsan-threads`'s, under TSan).
#
# HOW IT STOPS: the whole of it runs in one network namespace under `timeout -k
# 2 260`; every process it starts is under a timeout of its own and killed by
# pid; waits are counts of 0.5 s looks. The directory is mktemp's, checked by
# shape, and removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
if [ "$1" != inside ]; then
	if ! unshare -Urn true 2>/dev/null; then
		echo "node_wide: no user namespaces here, so nothing was looked at"
		exit 1
	fi
	exec timeout -k 2 260 unshare -Urn sh "$0" inside
fi
N=$here/netcfgd
C=$here/ncfg
OLD=${NCFG_OLD_NETCFGD-/usr/sbin/netcfgd}
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "node_wide: odd scratch $R"; exit 1;; esac
pids=
trap 'kill -KILL $pids 2>/dev/null; rm -rf "$R"' EXIT
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
gone() { # $1 pid
	kill -TERM "$1" 2>/dev/null
	wait "$1" 2>/dev/null
}
ip link set lo up
ip addr add 192.0.2.7/24 dev lo
ip route add default dev lo
# Links enough that the status is past 7 KB, as a router's is.
i=0
while [ $i -lt 24 ]; do
	ip link add "wide$i" type dummy && ip link set "wide$i" up &&
		ip addr add "198.51.100.$((i + 1))/32" dev "wide$i"
	i=$((i + 1))
done

mkdir -p "$R/a" "$R/run" "$R/conf" "$R/home" "$R/xdg"
chmod 700 "$R/a" "$R/xdg"
printf 'global {\n\tremote {\n\t\tobserve = true\n\t}\n}\n' > "$R/conf/netcfgd.conf"
export HOME="$R/home" XDG_RUNTIME_DIR="$R/xdg"
U=$R/xdg/fuzznet/fuzznetd.sock
unset NCFG_FUZZNET_SOCKET

serve() { # $1 the program, $2 its log: the host, on the one store
	NCFG_LOG=debug timeout -k 2 140 "$1" --run-dir "$R/run" --config-dir "$R/conf" \
		--no-apply-on-start --fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$2" 2>&1 &
	host=$!
	pids="$pids $host"
	n=0
	until [ -S "$R/run/fuzznet.sock" ] || [ $n -gt 16 ]; do sleep 0.5; n=$((n + 1)); done
}
user_host() { # $1 its log: this user's host, telling how it asked
	timeout -k 2 140 "$C" host --no-log-file --log-level=info > "$1" 2>&1 &
	node=$!
	pids="$pids $node"
	n=0
	until [ -S "$U" ] || [ $n -gt 12 ]; do sleep 0.5; n=$((n + 1)); done
}
at() { # $1 file: `ncfg status --at` until it answers, or 16 looks
	n=0
	until timeout 10 "$C" status --at "$key" --json > "$1" 2>&1 || [ $n -gt 16 ]; do
		sleep 0.5
		n=$((n + 1))
	done
	grep -q '"' "$1"
}
join() { # the user's host into the estate of whatever serves `run`
	timeout 40 "$C" pair --run-dir "$R/run" > "$R/pair" 2>&1 &
	pair=$!
	pids="$pids $pair"
	n=0
	until grep -q '^FZI1:' "$R/pair" 2>/dev/null || [ $n -gt 16 ]; do sleep 0.5; n=$((n + 1)); done
	code=$(sed -n 's/^\(FZI1:.*\)$/\1/p' "$R/pair")
	timeout 35 "$C" join "$code" > "$R/join" 2>&1
	wait $pair
	key=$(cat "$R/join")
}

old=
if [ -x "$OLD" ] && ! grep -q 'answered wide' "$OLD"; then
	old=$OLD
fi
if [ -n "$old" ]; then
	serve "$old" "$R/old.log"
	user_host "$R/node-old.log"
	join
	at "$R/old.json"
	check $? "a host from before ($old) is read through this user's host"
	python3 -I -c 'import json, sys; json.load(open(sys.argv[1]))' "$R/old.json" 2>/dev/null
	check $? "  whole: its status is JSON that parses ($(wc -c < "$R/old.json") bytes)"
	grep -q 'answered the old way what it did not answer wide' "$R/node-old.log"
	check $? "  asked wide, refused, and asked the old way, as the user's host says"
	gone "$host"
	gone "$node"
	# A new host is asked wide at once: the user's host started again forgets
	# the hour it would ask this one the old way.
else
	echo "node_wide: no netcfgd from before here (NCFG_OLD_NETCFGD, $OLD): that case is UNLOOKED AT"
fi

serve "$N" "$R/new.log"
user_host "$R/node.log"
[ -n "$old" ] || join
at "$R/warm.json"
check $? "this tree's host is read through this user's host"

before=$(grep -c '`status` is read whole' "$R/new.log")
timeout 10 "$C" status --at "$key" --json > "$R/wide.json" 2>&1
check $? "\`ncfg status --at\` answers"
calls=$(($(grep -c '`status` is read whole' "$R/new.log") - before))
[ "$calls" -eq 1 ]
check $? "  in one call of \`status\`, read whole ($calls)"

# A request asked of it, as the window asks each read: `ask`, one call, read whole.
before=$(grep -c '`ask` is read whole' "$R/new.log")
narrow=$(grep -c '`ask` is escaped onto a line' "$R/new.log")
timeout 10 "$C" plan --at "$key" > "$R/plan" 2>&1
check $? "\`ncfg plan --at\` answers ($(wc -c < "$R/plan") bytes)"
calls=$(($(grep -c '`ask` is read whole' "$R/new.log") - before))
narrow=$(($(grep -c '`ask` is escaped onto a line' "$R/new.log") - narrow))
[ "$calls" -eq 1 ] && [ "$narrow" -eq 0 ]
check $? "  in one call of \`ask\`, read whole ($calls, $narrow escaped)"

# The same status paged in text, as every read was before: a call a page.
before=$(grep -c '`status` is escaped onto a line' "$R/new.log")
python3 -I - "$U" "$key" > "$R/paged" 2>&1 <<'PAGES'
import socket, sys, urllib.parse
path, key = sys.argv[1], sys.argv[2]
def ask(line):
	s = socket.socket(socket.AF_UNIX)
	s.settimeout(10)
	s.connect(path)
	s.sendall((line + "\n").encode())
	got = b""
	while not got.endswith(b"\n"):
		more = s.recv(4096)
		if not more:
			break
		got += more
	return got.decode().strip()
at, calls, total = 0, 0, None
while total is None or at < total:
	said = ask("rrpc status at %s %d" % (key, at))
	calls += 1
	if not said.startswith("ok ") or calls > 64:
		print("refused", said[:80])
		sys.exit(1)
	page = urllib.parse.unquote(said[3:])
	head = page.split("\n", 1)[0].split()
	total, at = int(head[1]), int(head[2]) + int(head[3])
print(calls, total)
PAGES
check $? "the same status paged in text, as before ($(cat "$R/paged"))"
pages=$(cut -d' ' -f1 "$R/paged")
size=$(cut -d' ' -f2 "$R/paged")
escaped=$(($(grep -c '`status` is escaped onto a line' "$R/new.log") - before))
[ "${size:-0}" -gt 7000 ] && [ "${pages:-0}" -ge 7 ] && [ "$escaped" -eq "$pages" ]
check $? "  a status of $size bytes took $pages calls, each escaped onto a line ($escaped)"

# **From several threads at once** (10.1142, fuzznet sec 2090): the window reads
# its panes on a pool, each call a handle of its own and no lock. Eight threads,
# each by turns the status and a `hello`, every answer whole and its own kind.
before=$(grep -c '`status` is read whole' "$R/new.log")
asks=$(grep -c '`ask` is read whole' "$R/new.log")
timeout 120 "${NCFG_THREADS_AT:-$here/tests/threads_at}" "$U" "$key" 8 60 > "$R/threads" 2> "$R/threads.err"
check $? "eight threads read it at once: $(cat "$R/threads")"
[ -s "$R/threads.err" ] && head -5 "$R/threads.err"
calls=$(($(grep -c '`status` is read whole' "$R/new.log") - before))
asks=$(($(grep -c '`ask` is read whole' "$R/new.log") - asks))
[ "$calls" -eq 240 ] && [ "$asks" -eq 240 ]
check $? "  each a call read whole ($calls of status, $asks of ask, of 240 each)"

gone "$node"
gone "$host"
[ $failed -eq 0 ] && [ -n "$old" ] && exit 0
[ $failed -eq 0 ] && { echo "node_wide: passed, but a host from before was not looked at"; exit 0; }
exit 1
