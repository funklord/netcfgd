#!/bin/sh
# node_remote.sh -- a stock netcfgd has fuzznet's verbs, and listens on the
# network only where the config opens `global { remote }` (doc/journal.md 10.721).
# Run by `make test`. Each daemon runs in a network namespace of its own, so the
# fixed port cannot meet another run's; where namespaces are not allowed the
# script says so and fails, since a port not looked at is no pass.
#
# HOW IT STOPS: each daemon is under `timeout -k 2 45` and killed by pid at the
# end of its case; waits are counts of 0.5 s looks. The directory is mktemp's,
# checked by shape, and removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
N=$here/netcfgd
# In memory where there is room for it: a node syncs its store as it writes, and
# on a disk others keep busy one sync took 1.4 s and these waits ran out.
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "node_remote: odd scratch $R"; exit 1;; esac
trap 'rm -rf "$R"' EXIT
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}
if ! unshare -Urn true 2>/dev/null; then
	echo "node_remote: no user namespaces here, so the port cannot be looked at"
	exit 1
fi

# One daemon, in its namespace: `$1` the case's name, `$2` its remote block.
# Writes what `add peer` of nothing answered, and whether port 48090 is bound.
one() {
	d=$R/$1
	mkdir -p "$d/a" "$d/run" "$d/conf"
	chmod 700 "$d/a"
	printf 'global {\n%s}\n' "$2" > "$d/conf/netcfgd.conf"
	unshare -Urn sh -c '
		timeout -k 2 45 "$1" --run-dir "$2/run" --config-dir "$2/conf" \
			--no-apply-on-start --fuzznet-dir "$2/a" --fuzznet-arg --no-log-file \
			> "$2/log" 2>&1 &
		pid=$!
		n=0
		until [ -S "$2/run/fuzznet.sock" ] || [ $n -gt 12 ]; do sleep 0.5; n=$((n + 1)); done
		sleep 1
		python3 -I -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(4); s.connect(sys.argv[1])
s.sendall(b\"get prekey\n\"); print(s.recv(4096).decode(errors=\"replace\").strip()[:40])
" "$2/run/fuzznet.sock" > "$2/prekey" 2>&1
		cat /proc/net/udp /proc/net/udp6 > "$2/udp" 2>/dev/null
		ask() { # $1 socket, $2 line
			python3 -I -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(sys.argv[1])
s.sendall((sys.argv[2] + \"\n\").encode()); print(s.recv(4096).decode(errors=\"replace\").strip())
" "$1" "$2" 2>&1
		}
		ip link set lo up
		ip addr add 192.0.2.7/24 dev lo
		ip route add default dev lo
		# A device beside it: `ncfg pair` draws a code and waits, and the device
		# told only the code joins, which is what ends the wait.
		mkdir -m 700 "$2/device" "$2/xdg"
		XDG_RUNTIME_DIR=$2/xdg timeout -k 2 40 "${1%netcfgd}fuzznet-build/fuzznetd" \
			--fuzznet-dir="$2/device" --no-log-file --udp-port=48123 \
			--fuzznet-service=1 --fuzznet-product=6 > "$2/device.log" 2>&1 &
		device=$!
		timeout 12 "${1%netcfgd}ncfg" pair --run-dir "$2/run" > "$2/pair" 2>&1 &
		pair=$!
		n=0
		until grep -q "^FZI1:" "$2/pair" 2>/dev/null || ! kill -0 $pair 2>/dev/null || [ $n -gt 16 ]; do
			sleep 0.5
			n=$((n + 1))
		done
		code=$(sed -n "s/^\(FZI1:.*\)$/\1/p" "$2/pair")
		if [ -n "$code" ]; then
			python3 -I -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(4); s.connect(sys.argv[1])
s.sendall((\"add join \" + sys.argv[2] + \"\n\").encode()); print(s.recv(4096).decode(errors=\"replace\").strip())
" "$2/xdg/fuzznet/fuzznetd.sock" "$code" > "$2/join" 2>&1
		fi
		wait $pair
		echo $? > "$2/pair.status"
		# And back out: the device reaches the host until it is revoked.
		host=$(ask "$2/xdg/fuzznet/fuzznetd.sock" "list peer" | cut -d" " -f4)
		n=0
		while ! ask "$2/xdg/fuzznet/fuzznetd.sock" "rrpc status at $host" | grep -q "^ok" &&
			[ $n -lt 16 ]; do sleep 0.5; n=$((n + 1)); done
		ask "$2/xdg/fuzznet/fuzznetd.sock" "rrpc status at $host" | cut -c1-2 > "$2/before"
		"${1%netcfgd}ncfg" pair list --run-dir "$2/run" > "$2/listed" 2>&1
		"${1%netcfgd}ncfg" pair list --json --run-dir "$2/run" > "$2/listed.json" 2>&1
		"${1%netcfgd}ncfg" pair revoke "$(tail -1 "$2/listed")" --run-dir "$2/run" > "$2/revoked" 2>&1
		echo $? > "$2/revoke.status"
		"${1%netcfgd}ncfg" pair list --run-dir "$2/run" > "$2/listed.after" 2>&1
		ask "$2/xdg/fuzznet/fuzznetd.sock" "rrpc status at $host" | cut -c1-40 > "$2/after"
		kill -TERM $device 2>/dev/null
		wait $device 2>/dev/null
		kill -TERM $pid 2>/dev/null
		wait $pid 2>/dev/null
	' sh "$N" "$d"
}

# 48090 is BBDA in the hex /proc writes.
one closed ''
grep -q '^ok ' "$R/closed/prekey"
check $? "a stock netcfgd answers fuzznet's verbs ($(cut -c1-24 "$R/closed/prekey"))"
! grep -q ':BBDA ' "$R/closed/udp"
check $? "and with nothing opened it binds no port"

[ "$(cat "$R/closed/pair.status")" != 0 ] && grep -q 'ncfg pair open' "$R/closed/pair"
check $? "and \`ncfg pair\` says what to open rather than draw a code nothing answers"

one open '	remote {
		view   = true
	}
'
grep -q '^ok ' "$R/open/prekey"
check $? "with \`remote\` opened it still does"
grep -q ':BBDA ' "$R/open/udp"
check $? "and it serves its remote hop on netcfgd's port"

grep -q '^FZI1:' "$R/open/pair" && grep -q 'at 192.0.2.7,' "$R/open/pair"
check $? "and \`ncfg pair\` draws a code, saying where this machine is reached"
[ "$(cat "$R/open/pair.status")" = 0 ] && grep -q 'A device joined' "$R/open/pair"
check $? "and a device told only that code joins, which ends the wait ($(cat "$R/open/join"))"

[ "$(cat "$R/open/before")" = ok ]
check $? "and that device reaches the host's status"
[ "$(cat "$R/open/revoke.status")" = 0 ] && [ -s "$R/open/listed" ] && [ ! -s "$R/open/listed.after" ]
check $? "\`ncfg pair list\` names it, and \`ncfg pair revoke\` takes it off the list"
python3 -I -c 'import json, sys
assert [r["host"] for r in json.load(open(sys.argv[1]))] == open(sys.argv[2]).read().split()' \
	"$R/open/listed.json" "$R/open/listed"
check $? "  and as JSON too"
! grep -q '^ok' "$R/open/after"
check $? "and revoked, it reaches nothing ($(cat "$R/open/after"))"

# **The port taken by somebody else**: the network is lost and said to be, and the
# machine's own clients are not (project.md 10.1054).
mkdir -p "$R/taken/a" "$R/taken/run" "$R/taken/conf"
chmod 700 "$R/taken/a"
printf 'global {\n\tremote {\n\t\tview = true\n\t}\n}\n' > "$R/taken/conf/netcfgd.conf"
unshare -Urn sh -c '
	d=$2
	ip link set lo up
	timeout 30 python3 -I -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"127.0.0.1\", 48090)); print(1, flush=True); time.sleep(29)
" > "$d/holding" &
	holder=$!
	n=0
	until [ -s "$d/holding" ] || [ $n -gt 20 ]; do sleep 0.2; n=$((n + 1)); done
	timeout -k 2 25 "$1" --run-dir "$d/run" --config-dir "$d/conf" --no-apply-on-start \
		--fuzznet-dir "$d/a" --fuzznet-arg --no-log-file > "$d/log" 2>&1 &
	pid=$!
	n=0
	until [ -S "$d/run/fuzznet.sock" ] || [ $n -gt 16 ]; do sleep 0.5; n=$((n + 1)); done
	timeout 8 "${1%netcfgd}ncfg" reload --run-dir "$d/run" > "$d/reload" 2>&1
	echo $? > "$d/reload.status"
	kill -TERM $holder 2>/dev/null
	wait $holder 2>/dev/null
	n=0
	until grep -q ":BBDA " /proc/net/udp6 /proc/net/udp || [ $n -gt 24 ]; do sleep 0.5; n=$((n + 1)); done
	cat /proc/net/udp /proc/net/udp6 > "$d/udp.freed" 2>/dev/null
	kill -TERM $pid 2>/dev/null
	wait 2>/dev/null
' sh "$N" "$R/taken"
[ "$(cat "$R/taken/reload.status")" = 0 ]
check $? "with the port held by another program, \`ncfg\` is still answered ($(head -c 40 "$R/taken/reload"))"
grep -q 'UDP 48090 is held by another program' "$R/taken/log"
check $? "  and the log says what was lost, and how to get it back"
grep -q ':BBDA ' "$R/taken/udp.freed"
check $? "  and with that program gone, the port is served with nobody's help"

# Another daemon of ours on the same store had the port first, as diskcfgd has where
# netcfgd is upgraded: one node for both, so the estate reaches this one through it.
mkdir -p "$R/shared/a" "$R/shared/run1" "$R/shared/run2" "$R/shared/conf"
chmod 700 "$R/shared/a"
cp "$R/taken/conf/netcfgd.conf" "$R/shared/conf/"
unshare -Urn sh -c '
	d=$2
	ip link set lo up
	for at in 1 2; do
		timeout -k 2 25 "$1" --run-dir "$d/run$at" --config-dir "$d/conf" --no-apply-on-start \
			--fuzznet-dir "$d/a" --fuzznet-arg --no-log-file > "$d/log$at" 2>&1 &
		pids="${pids:-} $!"
		n=0
		until [ -S "$d/run$at/fuzznet.sock" ] || [ $n -gt 16 ]; do sleep 0.5; n=$((n + 1)); done
		sleep 1
	done
	timeout 8 "${1%netcfgd}ncfg" status --run-dir "$d/run2" > "$d/status" 2>&1
	echo $? > "$d/status.status"
	kill -TERM $pids 2>/dev/null
	wait 2>/dev/null
' sh "$N" "$R/shared"
[ "$(cat "$R/shared/status.status")" = 0 ] && grep -q 'passes on what is asked of netcfgd' "$R/shared/log2"
check $? "with the port held by whoever serves this machine's node, that is said"
! grep -q 'not reached over the network' "$R/shared/log2"
check $? "  and not that the machine is cut off"

# The one step: `ncfg pair open` against a running daemon, which opens its port by
# starting itself over (10.1061): the same process, no restart asked of anybody. A
# key of the `remote` block that was there before stays, and the file gone, so is
# the port.
mkdir -p "$R/opening/a" "$R/opening/run" "$R/opening/conf/conf.d"
chmod 700 "$R/opening/a"
printf 'global {\n}\n' > "$R/opening/conf/netcfgd.conf"
printf 'global {\n\tremote {\n\t\tvisitors = "none"\n\t}\n}\n' > "$R/opening/conf/conf.d/visitors.conf"
unshare -Urn sh -c '
	d=$2
	timeout -k 2 60 "$1" --run-dir "$d/run" --config-dir "$d/conf" --no-apply-on-start \
		--fuzznet-dir "$d/a" --fuzznet-arg --no-log-file > "$d/log2" 2>&1 &
	pid=$!
	n=0
	until [ -S "$d/run/fuzznet.sock" ] || [ $n -gt 12 ]; do sleep 0.5; n=$((n + 1)); done
	pgrep -P $pid > "$d/pid.before"
	"${1%netcfgd}ncfg" pair open --run-dir "$d/run" --config-dir "$d/conf" > "$d/opened" 2>&1
	echo $? > "$d/opened.status"
	cat /proc/net/udp /proc/net/udp6 > "$d/udp.opened" 2>/dev/null
	pgrep -P $pid > "$d/pid.after"
	timeout 10 "${1%netcfgd}ncfg" status --run-dir "$d/run" > "$d/status" 2>&1
	echo $? > "$d/status.status"
	cp "$d/conf/conf.d/visitors.conf" "$d/edited"
	rm "$d/conf/conf.d/visitors.conf"
	n=0
	while grep -q ":BBDA " /proc/net/udp6 /proc/net/udp && [ $n -lt 30 ]; do sleep 0.5; n=$((n + 1)); done
	cat /proc/net/udp /proc/net/udp6 > "$d/udp.shut" 2>/dev/null
	kill -TERM $pid 2>/dev/null
	wait $pid 2>/dev/null
' sh "$N" "$R/opening"
[ "$(cat "$R/opening/opened.status")" = 0 ] && grep -q 'root = true' "$R/opening/edited" &&
	grep -q 'visitors = "none"' "$R/opening/edited"
check $? "\`ncfg pair open\` adds to the \`remote\` block there is ($(cut -c1-40 "$R/opening/opened"))"
grep -q ':BBDA ' "$R/opening/udp.opened"
check $? "and netcfgd's port is served when it returns"
[ -s "$R/opening/pid.before" ] && cmp -s "$R/opening/pid.before" "$R/opening/pid.after"
check $? "  by the same process, started over"
[ "$(cat "$R/opening/status.status")" = 0 ]
check $? "  which answers ($(head -c 40 "$R/opening/status" | tr '\n' ' '))"
! grep -q ':BBDA ' "$R/opening/udp.shut"
check $? "and the block taken away, the port is shut again"

[ "$failed" -eq 0 ] && echo "node_remote: all checks passed"
exit "$failed"
