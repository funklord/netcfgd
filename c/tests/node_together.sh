#!/bin/sh
# node_together.sh -- one change on three hosts at the same moment (`ncfg together`,
# doc/decision/0349). Run by `make test`; needs no privilege but namespaces.
#
# Three hosts, each a netcfgd with a name and a network of its own in this script's
# user namespace, on one bridge: h1, h2 and h3, in one estate. The operator is a user of
# h1, whose own fuzznetd reaches the others, so the change moves the ground they stand on
# as well. The change is a renumbering: after it every host is at another address, and
# the operator has to find each again to say that it stands.
#
#   - all three move, within a moment of each other, and it stands;
#   - one whose file does not compile: nothing is changed anywhere;
#   - stopped before the instant: nothing is changed anywhere;
#   - one cut off by the change: the others put it back, and so does that one, alone;
#   - the operator killed once the hosts are told: they make the change and undo it alone.
#
# HOW IT STOPS: every wait is a count of looks, every command is under `timeout`, the
# daemons and the namespaces' holders are under `timeout -k 5 900` and killed by pid in the
# trap. The directory is mktemp's, checked by shape, and removed at the end.
PATH=$PATH:/usr/sbin:/sbin
if [ "${1:-}" != inside ]; then
	if ! unshare -Urn sh -c 'ip link add try0 type bridge && unshare -nu true' 2>/dev/null; then
		echo "node_together: no namespaces or bridges to be had here, so NOT tested"
		exit 0
	fi
	exec unshare -Urnm sh "$0" inside
fi
here=$(cd "$(dirname "$0")/.." && pwd)
N=$here/netcfgd F=$here/fuzznet-build/fuzznetd C=$here/ncfg
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/nct.XXXXXX") || exit 1
case "$R" in "$T"/nct.?*) ;; *) echo "node_together: odd scratch $R"; exit 1;; esac
failed=0
pids=
stop() {
	for p in $pids; do kill -TERM "$p" 2>/dev/null; done
	for p in $pids; do wait "$p" 2>/dev/null; done
	rm -rf "$R"
}
trap stop EXIT
trap "exit 1" HUP INT PIPE TERM
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-76s ok\n' "$2"; else printf '%-76s FAILED\n' "$2"; failed=1; fi
}
ask() { # $1 socket, $2 line: one reply line from a fuzznet local socket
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
wait_for() { # $1 seconds, then a command
	n=$(($1 * 2)); shift
	until "$@" > /dev/null 2>&1; do
		[ "$n" -gt 0 ] || return 1
		sleep 0.5; n=$((n - 1))
	done
}

# A host's place in a network, and a way out of it, by which netcfgd tells which of
# its addresses the estate is to find it at.
lan() { # $1 the network, $2 the host
	printf 'interface eth0 {\n\tconfig = "10.9.%s.%s/24"\n\troutes = "default via 10.9.%s.254"\n}\n' "$1" "$2" "$1"
}

# ---- three hosts on one bridge
ip link set lo up
ip link add br0 type bridge && ip link set br0 up
for i in 1 2 3; do
	mkdir -p "$R/h$i/etc/conf.d" "$R/h$i/run" "$R/h$i/store"
	# A machine of its own to fuzznet too, which names one by /etc/machine-id.
	printf '%032d\n' "$i" > "$R/h$i/machine-id"
	# And a /var/lib of its own, where the estate's named files land (0350).
	timeout -k 5 900 unshare -nmu sh -c 'mount -t tmpfs tmpfs /var/lib && mkdir -p /var/lib/netcfgd/named || exit 1; for f in /etc/machine-id /var/lib/dbus/machine-id; do [ ! -e $f ] || mount --bind "$0" $f; done; exec sleep 900' "$R/h$i/machine-id" &
	pids="$pids $!"
	echo $! > "$R/h$i/timeout"
	n=0
	until holder=$(cat /proc/"$(cat "$R/h$i/timeout")"/task/*/children 2>/dev/null | tr -d ' ') && [ -n "$holder" ] &&
		[ "$(readlink "/proc/$holder/ns/net")" != "$(readlink /proc/$$/ns/net)" ]; do
		[ "$n" -lt 50 ] || { echo "node_together: no namespace for h$i"; exit 1; }
		sleep 0.1; n=$((n + 1))
	done
	echo "$holder" > "$R/h$i/holder"
	ip link add "v$i" type veth peer name eth0 netns "$holder"
	ip link set "v$i" master br0 up
	nsenter -t "$holder" -n ip link set lo up
	nsenter -t "$holder" -u sh -c "hostname h$i"
	printf 'global {\n\tcontrol {\n\t\tobserve = "any"\n\t\tadmin = "any"\n\t}\n\tremote {\n\t\tobserve = true\n\t\tadmin = true\n\t}\n}\n' > "$R/h$i/etc/netcfgd.conf"
	lan 0 "$i" > "$R/h$i/etc/conf.d/lan.conf"
done
on() { # $1 a host's number, then a command
	h=$1; shift
	nsenter -t "$(cat "$R/h$h/holder")" -n -u -m "$@"
}
# The same in the background, its pid in `pids`: `exec`, or what is killed at the end
# is a shell, and the daemon under it goes on.
start() {
	h=$1; out=$2; shift 2
	( exec nsenter -t "$(cat "$R/h$h/holder")" -n -u -m "$@" > "$out" 2>&1 ) &
	pids="$pids $!"
}
timeout 20 "$F" --fuzznet-dir="$R/h1/store" --new-root --fuzznet-service=1 --fuzznet-product=1 > "$R/root.out" 2>&1
check $? "h1's store is made the root of an estate"
for i in 1 2 3; do
	start $i "$R/h$i/log" timeout -k 5 900 "$N" --run-dir "$R/h$i/run" --config-dir "$R/h$i/etc" --fuzznet-dir "$R/h$i/store" \
		--fuzznet-arg "--socket=$R/h$i/node.sock" --fuzznet-arg --no-log-file --fuzznet-arg --udp-port=48090 \
		--fuzznet-arg --fuzznet-service=1 --fuzznet-arg --fuzznet-product=1
done
mkdir -p "$R/user" "$R/xdg" && chmod 700 "$R/xdg"
export XDG_RUNTIME_DIR="$R/xdg"
start 1 "$R/user.log" timeout -k 5 900 "$F" --fuzznet-dir="$R/user" --no-log-file --udp-port=48095 \
	--fuzznet-service=1 --fuzznet-product=1
U=$R/xdg/fuzznet/fuzznetd.sock
up() { [ -S "$R/h1/node.sock" ] && [ -S "$R/h2/node.sock" ] && [ -S "$R/h3/node.sock" ] && [ -S "$U" ]; }
wait_for 60 up
check $? "three netcfgds serve their nodes, and the operator's fuzznetd beside h1's"
at() { on "$1" ip -4 -o addr show eth0 2>/dev/null | awk '{ print $4 }' | tr '\n' ' '; }
all_at() { [ "$(at 1)" = "10.9.$1.1/24 " ] && [ "$(at 2)" = "10.9.$1.2/24 " ] && [ "$(at 3)" = "10.9.$1.3/24 " ]; }
wait_for 30 all_at 0
check $? "  each with its address"
join() { # $1 a node's socket, $2 a name: joins h1's estate
	prekey=$(ask "$1" 'get prekey' | sed -n 's/^ok \([^ ]*\)$/\1/p')
	ask "$R/h1/node.sock" "add peer $prekey delegable" | sed -n 's/^ok \([^ ]*\)$/\1/p' > "$R/card-$2"
	case $(ask "$1" "add join $R/card-$2 10.9.0.1 48090") in ok*) ;; *) return 1 ;; esac
	sleep 1
	wait_for 40 sh -c "[ -S '$1' ]"
}
join "$R/h2/node.sock" h2 && join "$R/h3/node.sock" h3 && join "$U" user
check $? "h2, h3 and the operator join h1's estate"
ncfg() { verb=$1; shift; on 1 timeout "${LIMIT:-60}" "$C" "$verb" --run-dir "$R/h1/run" "$@"; }
knows() { ncfg status --at "$1" | grep -q '^node '; }
wait_for 120 knows h2 && wait_for 60 knows h3
check $? "  and the operator reaches both by name"

# ---- the estate's settings compared (`ncfg config compare`, project.md 10.1085)
office() { # $1 the metric
	printf 'network "Office" {\n\tmetric = %s\n\twifi { psk = "@secret:office" }\n}\n' "$1"
}
for i in 1 2 3; do office 50 > "$R/h$i/etc/conf.d/office.conf"; done
# The same network on h3, written in other words and beside its own interface.
printf 'network "Office" { wifi { psk = "@secret:office" }; metric = 50 }\n' > "$R/h3/etc/conf.d/office.conf"
ncfg config compare h1 h2 h3 > "$R/same.out" 2>&1
[ $? -eq 0 ] && grep -q '^the 3 hosts say the same' "$R/same.out"
check $? "three hosts with the same network, one in other words, compare the same"
sed 's/^/    /' "$R/same.out"
office 60 > "$R/h2/etc/conf.d/office.conf"
ncfg config compare h1 h2 h3 > "$R/differ.out" 2>&1
[ $? -ne 0 ] && grep -q '^network "Office" metric$' "$R/differ.out" &&
	grep -q '^    h1, h3: 50$' "$R/differ.out" && grep -q '^    h2: 60$' "$R/differ.out"
check $? "  one host's metric changed is said, with who has which"
sed 's/^/    /' "$R/differ.out"
ncfg config compare > "$R/every.out" 2>&1
grep -q '^network "Office" metric$' "$R/every.out" && grep -q '^    h1, h3: 50$' "$R/every.out"
check $? "  and with no host named, among every host of the estate, by name"
sed 's/^/    /' "$R/every.out"
for i in 1 2 3; do rm -f "$R/h$i/etc/conf.d/office.conf"; done

# ---- the estate's file (`ncfg config publish`, 0350)
estate() { # $1 the Office network's metric, then more text
	printf 'network "Office" {\n\tmetric = %s\n\twifi { psk = "@secret:office" }\n}\n%b' "$1" "${2:-}"
}
kept() { # $1 a host's number, $2 what its estate drop-in says
	grep -q "$2" "$R/h$1/etc/conf.d/00-estate.conf" 2>/dev/null
}
estate 70 > "$R/estate1.conf"
ncfg config publish "$R/estate1.conf" > "$R/publish1.out" 2>&1 &&
	wait_for 150 sh -c "grep -q 'metric = 70' '$R/h1/etc/conf.d/00-estate.conf' && grep -q 'metric = 70' '$R/h2/etc/conf.d/00-estate.conf' && grep -q 'metric = 70' '$R/h3/etc/conf.d/00-estate.conf'"
check $? "a file published from h1 is taken by every host, as its first drop-in"
sed 's/^/    /' "$R/publish1.out"
ncfg config compare h1 h2 h3 > "$R/after.out" 2>&1
check $? "  and the three compare the same"
printf 'network "Guest" {\n\tmetric = 10\n\twifi { open = true }\n}\n' > "$R/h3/etc/conf.d/guest.conf"
estate 80 'network "Guest" {\n\tmetric = 900\n\twifi { open = true }\n}\n' > "$R/estate2.conf"
ncfg config publish "$R/estate2.conf" > "$R/publish2.out" 2>&1 &&
	wait_for 150 sh -c "grep -q 'metric = 80' '$R/h1/etc/conf.d/00-estate.conf' && grep -q 'metric = 80' '$R/h2/etc/conf.d/00-estate.conf'"
check $? "a second version, defining a network h3 has of its own, is taken by h1 and h2"
wait_for 30 grep -q "the estate's file .* is not taken" "$R/h3/log" && kept 3 'metric = 70'
check $? "  and refused by h3, which keeps the last it took and says why"
grep "the estate's file .* is not taken" "$R/h3/log" | head -1 | cut -c1-200 | sed 's/^/    /'
ncfg config compare h1 h2 h3 > "$R/versions.out" 2>&1
[ $? -ne 0 ] && grep -q "^the estate's file$" "$R/versions.out" && grep -q '^    h1, h2: [0-9a-f]\{12\}$' "$R/versions.out" &&
	grep -q '^    h3: [0-9a-f]\{12\}$' "$R/versions.out"
check $? "  and \`ncfg config compare\` says which version each took"
sed 's/^/    /' "$R/versions.out"
rm -f "$R/h3/etc/conf.d/guest.conf"
wait_for 40 kept 3 'metric = 80'
check $? "  and takes it by itself once its own is gone"
printf 'interface eth0 {\n\tconfig = "dhcp"\n}\n' > "$R/estate3.conf"
ncfg config publish "$R/estate3.conf" > "$R/publish3.out" 2>&1
[ $? -ne 0 ] && grep -q "each host's own" "$R/publish3.out"
check $? "a file saying what is each host's own is not published"

# ---- another host's configuration backed up and restored (project.md 10.1164). A file of
# some size, as a request and an answer over a line go in pieces (10.695).
{ seq 1 6000 | sed 's/^/# line /'; printf 'device "d9" { kind = "dummy" }\n'; } > "$R/h2/etc/conf.d/long.conf"
cp -r "$R/h2/etc" "$R/h2-before"
ncfg config backup "$R/h2.tar" --at h2 > "$R/backup.out" 2>&1 &&
	tar -xOf "$R/h2.tar" conf.d/long.conf | cmp -s - "$R/h2-before/conf.d/long.conf"
check $? "another host's configuration is backed up whole"
rm "$R/h2/etc/conf.d/long.conf"
echo '# extra' > "$R/h2/etc/conf.d/extra.conf"
ncfg config restore "$R/h2.tar" --at h2 --confirm-within 100 > "$R/restore.out" 2>&1 &&
	diff -r "$R/h2/etc" "$R/h2-before" && grep -q 'ncfg confirm --at' "$R/restore.out"
check $? "  and restored there, under a window"
wait_for 40 ncfg revert --at h2 && [ -e "$R/h2/etc/conf.d/extra.conf" ] &&
	[ ! -e "$R/h2/etc/conf.d/long.conf" ]
check $? "  which puts every file back"
mkdir -p "$R/hook/conf.d"
lan 0 2 | sed 's/^}/\tpost_up {\n\t\ttrue\n\t}\n}/' > "$R/hook/conf.d/lan.conf"
tar -C "$R/hook" -cf "$R/hook.tar" conf.d/lan.conf
ncfg config restore "$R/hook.tar" --at h2 > "$R/hook.out" 2>&1
[ $? -ne 0 ] && grep -q 'uid 0' "$R/hook.out" && [ -e "$R/h2/etc/conf.d/extra.conf" ]
check $? "  and one that brings a hook is refused from here, with nothing changed"
rm -f "$R/h2/etc/conf.d/extra.conf"

# ---- $1 a directory, $2 the network every host is to be in
renumber() {
	for i in here:1 h2:2 h3:3; do
		mkdir -p "$R/$1/${i%:*}"
		lan "$2" "${i#*:}" > "$R/$1/${i%:*}/lan.conf"
	done
}
renumber move 1
for i in 1 2 3; do
	start $i "$R/h$i/moved" timeout 60 ip -ts -4 monitor address
done
asked=$(date +%s)
(
	wait_for 200 grep -q '^it stands' "$R/move.out" && echo $(( $(date +%s) - asked - 6 )) > "$R/stood"
) &
timer=$!
LIMIT=260 ncfg together "$R/move" --in 6 > "$R/move.out" 2>&1
code=$?
wait $timer
[ $code -eq 0 ] && grep -q '^it stands on every host' "$R/move.out" && all_at 1
check $? "three hosts are renumbered together, and found again at their new addresses"
grep -q 'every one of them moves' "$R/move.out"
check $? "  and told beforehand how to move with nothing cut"
echo "    it stood $(cat "$R/stood" 2>/dev/null || echo not) s after the instant"
sed 's/^/    /' "$R/move.out"
spread=$(for i in 1 2 3; do sed -n 's/^\[[^T]*T\([0-9:.]*\)\].*/\1/p' "$R/h$i/moved" | head -1; done | python3 -I -c '
import sys
t = [sum(float(x) * k for x, k in zip(l.split(":"), (3600, 60, 1))) for l in sys.stdin.read().split()]
print(int((max(t) - min(t)) * 1000) if len(t) == 3 else 99999)')
[ "$spread" -lt 1500 ]
check $? "  within a moment of each other ($spread ms)"
late=$(for i in 1 2 3; do sed -n 's/.*goes in now, \([0-9]*\) ms after its instant.*/\1/p' "$R/h$i/log" | tail -1; done | sort -n | tail -1)
echo "    the latest host came to the instant ${late:-?} ms after it"
grep -q '10.9.1.3' "$R/h3/etc/conf.d/lan.conf" && [ ! -e "$R/h3/run/undo" ] && [ ! -e "$R/h3/run/together" ]
check $? "  the files are in place, and nothing waits"
# What follows asks about a host's file or the instant, and a host out of reach answers
# neither: it once was after the move, and two checks below passed for that reason.
reached=$(date +%s)
wait_for 120 knows h3 && wait_for 120 knows h2
check $? "  and both are reached by name ($(( $(date +%s) - reached )) s)"

# ---- one that does not compile
renumber broken 2
echo 'interface eth0 {' > "$R/broken/h3/lan.conf"
ncfg together "$R/broken" > "$R/broken.out" 2>&1
[ $? -ne 0 ] && grep -q 'h3 .*could not' "$R/broken.out" && ! grep -q 'reaches' "$R/broken.out" && grep -q 'nothing was changed on any host' "$R/broken.out" && all_at 1
check $? "one host's file does not compile, and no host is changed"
[ ! -e "$R/h2/run/together" ]
check $? "  nor holds anything of it"

# ---- stopped before the instant
renumber stopped 2
start 1 "$R/stopped.out" "$C" together --run-dir "$R/h1/run" "$R/stopped" --in 15
asker=$!
wait_for 40 grep -q 'make the change in' "$R/stopped.out"
kill -TERM "$asker"
wait $asker
grep -q 'nothing was changed on any host' "$R/stopped.out" && all_at 1 && [ ! -e "$R/h2/run/together" ]
check $? "stopped before the instant, it is called off everywhere"

# ---- one cut off: h3 is sent where nobody is
renumber cut 2
printf 'interface eth0 {\n\tconfig = "172.31.0.3/30"\n}\n' > "$R/cut/h3/lan.conf"
LIMIT=150 ncfg together "$R/cut" --in 5 --confirm-within 30 > "$R/cut.out" 2>&1
[ $? -ne 0 ] && grep -q 'it does not stand' "$R/cut.out"
check $? "one host is cut off by the change, and it does not stand"
sed 's/^/    /' "$R/cut.out"
wait_for 60 all_at 1
check $? "  every host is back where it was, the one cut off by itself"
wait_for 120 knows h3 && wait_for 120 knows h2
check $? "  and is reached again"

# ---- the operator gone
renumber gone 2
start 1 "$R/gone.out" "$C" together --run-dir "$R/h1/run" "$R/gone" --in 6 --confirm-within 20
asker=$!
wait_for 40 grep -q 'make the change in' "$R/gone.out"
kill -KILL "$asker"
wait $asker 2>/dev/null
wait_for 20 all_at 2
check $? "the operator killed, the hosts make the change together all the same"
wait_for 60 all_at 1
check $? "  and, with nobody to say that it stands, each puts it back"

if [ $failed -ne 0 ]; then
	for f in h1/log h2/log h3/log user.log same.out differ.out every.out publish1.out publish2.out versions.out backup.out restore.out hook.out move.out broken.out stopped.out cut.out gone.out; do sed "s|^|  $f: |" "$R/$f" 2>/dev/null | tail -25; done
	echo "node_together: some checks FAILED"
	exit 1
fi
echo "node_together: all checks passed"
