#!/bin/sh
# socket_policy.sh -- the control sockets follow the policy in force (10.1147).
# A daemon bound them under a copy taken at its start and judged by it for good:
# on the remote socket a tier taken away was still told by `hello`, which 0092
# forbids, and a tier given was refused until netcfgd was started again. Two
# daemons, one given a tier while it runs and one with a tier taken away, asked
# on the remote socket each time, since the local one lets root do anything and
# a namespace's caller is root. Run by `make test`.
#
# HOW IT STOPS: each daemon is under `timeout -k 2 40` and killed by pid at the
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

if [ $failed -ne 0 ]; then
	for c in given taken; do echo "== $c log"; tail -20 "$R/$c/log"; done
fi
exit $failed
