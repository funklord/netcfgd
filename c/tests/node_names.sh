#!/bin/sh
# node_names.sh -- a host named past ASCII, and a host from before meeting one
# (project.md 10.1138, fuzznet sec 2087). Run by `make test`.
#
# A netcfgd host and this user's own host (`ncfg host`) joined to its estate,
# as node_wide.sh sets them up. The host is named "\303\205sas telefon" and an emoji at its own
# node; this user's host learns the name with the estate's settings, and
# `ncfg status --at` reaches the host by that name and says it, the emoji
# whole. A name with an override in it is refused, and the one before stays.
# `ncfg hold`, `holds` and `release` take the host by that name (10.1142).
#
# **A host from before**: the netcfgd installed here (`NCFG_OLD_NETCFGD`, else
# /usr/sbin/netcfgd), where its fuzznet knows no `words` (fef133cc). It serves
# the store first: the same name, set at it, is refused as malformed and its
# own name stays; this user's host, of this tree, names itself so, and the
# host from before does not take it -- its operator sees no name for it, or
# the one before. Where there is no such program the case is said loudly to
# be unlooked at.
#
# HOW IT STOPS: the whole of it runs in one network namespace under `timeout -k
# 2 300`; every process it starts is under a timeout of its own and killed by
# pid; waits are counts of 0.5 s looks. The directory is mktemp's, checked by
# shape, and removed at the end.
here=$(cd "$(dirname "$0")/.." && pwd)
if [ "$1" != inside ]; then
	if ! unshare -Urn true 2>/dev/null; then
		echo "node_names: no user namespaces here, so nothing was looked at"
		exit 1
	fi
	exec timeout -k 2 300 unshare -Urn sh "$0" inside
fi
N=$here/netcfgd
C=$here/ncfg
OLD=${NCFG_OLD_NETCFGD-/usr/sbin/netcfgd}
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncf.XXXXXX") || exit 1
case "$R" in "$T"/ncf.?*) ;; *) echo "node_names: odd scratch $R"; exit 1;; esac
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

mkdir -p "$R/a" "$R/run" "$R/conf" "$R/home" "$R/xdg"
chmod 700 "$R/a" "$R/xdg"
printf 'global {\n\tremote {\n\t\tobserve = true\n\t}\n}\n' > "$R/conf/netcfgd.conf"
export HOME="$R/home" XDG_RUNTIME_DIR="$R/xdg"
U=$R/xdg/fuzznet/fuzznetd.sock
H=$R/run/fuzznet.sock
unset NCFG_FUZZNET_SOCKET
# The name, escaped as fuzznet's local grammar carries it -- every byte past
# ASCII in one way, as it answers in the other -- and as it is shown.
NAME_LINE='%c3%85sas%20telefon%20%f0%9f%93%b1'
NAME_WORD=$(printf '\303\205sas%%20telefon%%20\360\237\223\261')
NAME=$(printf '\303\205sas telefon \360\237\223\261')
# U+202E, which would turn how the rest reads.
HIDING_LINE='%e2%80%aemallory'

ask() { # $1 socket, $2 line: fuzznet's one-line answer
	python3 -I - "$1" "$2" <<'ASK'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(10)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode())
got = b""
while not got.endswith(b"\n"):
	more = s.recv(4096)
	if not more:
		break
	got += more
sys.stdout.write(got.decode("utf-8", "replace").strip() + "\n")
ASK
}
serve() { # $1 the program, $2 its log: the host, on the one store
	NCFG_LOG=debug timeout -k 2 160 "$1" --run-dir "$R/run" --config-dir "$R/conf" \
		--no-apply-on-start --fuzznet-dir "$R/a" --fuzznet-arg --no-log-file > "$2" 2>&1 &
	host=$!
	pids="$pids $host"
	n=0
	until [ -S "$H" ] || [ $n -gt 16 ]; do sleep 0.5; n=$((n + 1)); done
}
user_host() { # $1 its log
	timeout -k 2 160 "$C" host --no-log-file --log-level=info > "$1" 2>&1 &
	node=$!
	pids="$pids $node"
	n=0
	until [ -S "$U" ] || [ $n -gt 12 ]; do sleep 0.5; n=$((n + 1)); done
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
learned() { # $1 socket, $2 host key, $3 the escaped value: until it holds it, 200 looks
	n=0
	until ask "$1" "get setting host=$2 host/name" | grep -q " $3\$" || [ $n -gt 200 ]; do
		sleep 0.5
		n=$((n + 1))
	done
	ask "$1" "get setting host=$2 host/name" | grep -q " $3\$"
}

old=
# This tree's netcfgd says this, and one from before fuzznet's sec 2087 does not.
if [ -x "$OLD" ] && ! grep -q 'no name fuzznet carries' "$OLD"; then
	old=$OLD
fi
if [ -n "$old" ]; then
	serve "$old" "$R/old.log"
	user_host "$R/node-old.log"
	join
	[ -n "$key" ]
	check $? "a host from before ($old) is joined by this user's host"
	before=$(ask "$H" "get setting host host/name")
	said=$(ask "$H" "set setting host host/name $NAME_LINE")
	echo "$said" | grep -q '^malformed'
	check $? "  a name past ASCII set at it is refused as malformed ($(echo "$said" | cut -c1-60))"
	[ "$(ask "$H" "get setting host host/name")" = "$before" ]
	check $? "  and its own stays ($before)"
	timeout 10 "$C" status --at "$NAME" > "$R/old-at" 2>&1
	[ $? -ne 0 ] && grep -q "is \`$NAME\`" "$R/old-at"
	check $? "  so \`ncfg status --at\` by that name finds no such host, and says so"
	mine=$(ask "$U" "get identity" | cut -d' ' -f2)
	said=$(ask "$U" "set setting host host/name $NAME_LINE")
	[ "$said" = ok ] || [ "${said#ok }" != "$said" ]
	check $? "  this user's host, of this tree, names itself so ($said)"
	sleep 5
	theirs=$(ask "$H" "get setting host=$mine host/name")
	! echo "$theirs" | grep -q "$NAME_WORD"
	check $? "  and the host from before does not take it ($theirs)"
	gone "$node"
	gone "$host"
else
	echo "node_names: no netcfgd from before here (NCFG_OLD_NETCFGD, $OLD): that case is UNLOOKED AT"
fi

serve "$N" "$R/new.log"
user_host "$R/node.log"
[ -n "$old" ] || join
[ -n "$key" ]
check $? "this tree's host, and this user's host joined to it"
said=$(ask "$H" "set setting host host/name $NAME_LINE")
[ "$said" = ok ] || [ "${said#ok }" != "$said" ]
check $? "the host is named past ASCII, an emoji in it ($said)"
learned "$U" "$key" "$NAME_WORD"
check $? "  and this user's host learns the name ($n looks of 0.5 s)"
timeout 10 "$C" status --at "$NAME" > "$R/at" 2>&1
check $? "\`ncfg status --at\` reaches it by that name"
head -1 "$R/at" | grep -qxF "node $key ($NAME)"
check $? "  and says it by name, the emoji whole ($(head -1 "$R/at" | cut -c1-30)...)"
said=$(ask "$H" "set setting host host/name $HIDING_LINE")
[ "$said" != ok ] && [ "${said#ok }" = "$said" ]
check $? "a name that turns the writing's direction is refused ($(echo "$said" | cut -c1-50))"
ask "$H" "get setting host host/name" | grep -q " $NAME_WORD\$"
check $? "  and the name before stays"

# fuzznet's hostup by that name (its sec 2094, 10.1142): `ncfg hold` sends it
# escaped as one word, and `ncfg holds` shows each listed name unescaped.
timeout 10 "$C" hold "$NAME" 5 names --run-dir "$R/run" > "$R/hold" 2>&1
check $? "\`ncfg hold\` holds the host by its name ($(head -c 50 "$R/hold"))"
timeout 10 "$C" holds "$NAME" --run-dir "$R/run" > "$R/held" 2>&1
grep -qF "$NAME: held until" "$R/held"
check $? "  \`ncfg holds NAME\` reads it held ($(head -c 40 "$R/held")...)"
timeout 10 "$C" holds --run-dir "$R/run" > "$R/said" 2>&1
grep -qF "$NAME  held by $NAME as " "$R/said"
check $? "  \`ncfg holds\` says the host and its holder by name"
timeout 10 "$C" holds --json --run-dir "$R/run" > "$R/list" 2>&1
grep -qF "\"machine_name\":\"$NAME\"" "$R/list"
check $? "  and its JSON carries the name unescaped"
timeout 10 "$C" release "$NAME" names --run-dir "$R/run" > "$R/release" 2>&1
check $? "\`ncfg release\` lets it go by the name ($(head -c 40 "$R/release"))"
timeout 10 "$C" holds "$NAME" --run-dir "$R/run" > "$R/after" 2>&1
grep -qF "$NAME: nothing holds it" "$R/after"
check $? "  and it reads idle again"

gone "$node"
gone "$host"
[ $failed -eq 0 ] && [ -n "$old" ] && exit 0
[ $failed -eq 0 ] && { echo "node_names: passed, but a host from before was not looked at"; exit 0; }
exit 1
