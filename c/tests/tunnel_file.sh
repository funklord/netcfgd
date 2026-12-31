#!/bin/sh
# tunnel_file.sh -- `ncfg tunnel add` with an OpenVPN file: what is kept, what is
# said, and who is refused (project.md 10.1157). Run by `make test`.
#
# An `.ovpn` can name programs openvpn runs as root, so one netcfgd keeps is held to
# directives that run none, and sending it is the `root` tier's all the same. The
# caller here is not root: one daemon gives it `root`, the other everything below,
# and the second has to be left with nothing at all.
#
# HOW IT STOPS: everything is in one user and network namespace under `timeout -k
# 2 80`; the two daemons are under `timeout -k 2 40` and ended by pid, every wait
# is a count of looks. The directory is mktemp's, checked by shape, and removed.
here=$(cd "$(dirname "$0")/.." && pwd)
if [ "$1" != inside ]; then
	if ! unshare -Un --map-user=1000 --map-group=1000 true 2>/dev/null; then
		echo "tunnel_file: no user namespaces here, so nothing was looked at"
		exit 1
	fi
	exec timeout -k 2 80 unshare -Un --map-user=1000 --map-group=1000 sh "$0" inside
fi
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/nct.XXXXXX") || exit 1
case "$R" in "$T"/nct.?*) ;; *) echo "tunnel_file: odd scratch $R"; exit 1;; esac
pid=
trap '[ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null; wait 2>/dev/null; rm -rf "$R"' EXIT
unset NCFG_FUZZNET_SOCKET NCFG_RUN_DIR NCFG_CONFIG_DIR
failed=0
check() { # $1 0 for ok, $2 what
	if [ "$1" -eq 0 ]; then printf '%-72s ok\n' "$2"; else printf '%-72s FAILED\n' "$2"; failed=1; fi
}

# A daemon whose tiers are $2, in a directory called $1.
start() {
	d=$R/$1
	mkdir -p "$d/run" "$d/conf/secrets" "$d/wpa"
	chmod 700 "$d/conf/secrets"
	printf 'global { control { %s } }\n' "$2" > "$d/conf/netcfgd.conf"
	NCFG_CONFIG_DIR="$d/conf" NCFG_RUN_DIR="$d/run" NCFG_WPA_CTRL_DIR="$d/wpa" \
		timeout -k 2 40 "$here/netcfgd" --no-apply-on-start --fuzznet-dir "" > "$d/log" 2>&1 &
	pid=$!
	i=0
	while [ ! -S "$d/run/netcfgd.sock" ] && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep 0.1; done
}
stop() { kill -TERM "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; pid=; }
ncfg() { timeout 10 "$here/ncfg" "$@" --run-dir "$d/run" --config-dir "$d/conf"; }
none() { [ -z "$(ls "$d/conf/secrets")" ] && [ -z "$(ls "$d/conf/conf.d" 2>/dev/null)" ]; }

printf 'client\r\nremote vpn.example 1194\n<ca>\nTHE-CA\n</ca>\n' > "$R/work.ovpn"
printf 'client\nremote x\nca ca.crt\nup /tmp/x\n' > "$R/needs.ovpn"
printf 'client\nremote x\nscript-security 2\nup /etc/openvpn/update-resolv-conf\n' > "$R/runs.ovpn"
printf 'client\nremote vpn.example\nauth-user-pass\n' > "$R/asks.ovpn"
{ echo client; echo remote x; head -c 65536 /dev/zero | tr '\0' '#'; } > "$R/long.ovpn"

start held 'root = "any"'
said=$(ncfg tunnel add "$R/work.ovpn" 2>&1)
cmp -s "$R/work.ovpn" "$d/conf/secrets/work" && [ "$(stat -c %a "$d/conf/secrets/work")" = 600 ]
check $? "the file is kept as it came, among the secrets, at 0600"
grep -q 'config = "@secret:work"' "$d/conf/conf.d/work.conf" && ! grep -rq THE-CA "$d/conf/conf.d" "$d/log"
check $? "the configuration names it, and holds nothing of it, nor does the log"
said=$(ncfg tunnel add "$R/needs.ovpn" 2>&1)
case "$said" in *'line 3 `ca`: it names a file'*'line 4 `up`'*) [ ! -e "$d/conf/secrets/needs" ];; *) false;; esac
check $? "one that refers to a file it did not bring is refused, with the line"
said=$(ncfg tunnel add "$R/runs.ovpn" 2>&1)
case "$said" in *'`script-security`'*--leave-out*'line 4 `up`'*) [ ! -e "$d/conf/secrets/runs" ];; *) false;; esac
check $? "one that runs a script too, and what can be left out is offered"
said=$(ncfg tunnel add "$R/runs.ovpn" --leave-out 2>&1)
case "$said" in *'left out: line 3 `script-security`, line 4 `up`'*) true;; *) false;; esac &&
	[ "$(cat "$d/conf/secrets/runs")" = "$(printf 'client\nremote x')" ]
check $? "  and left out where that is asked for, saying which"
ncfg tunnel add "$R/work.ovpn" >/dev/null 2>&1; [ $? -ne 0 ] && cmp -s "$R/work.ovpn" "$d/conf/secrets/work"
check $? "one of that name is not written over"
said=$(ncfg tunnel add "$R/asks.ovpn" 2>&1 </dev/null)
case "$said" in *--identity*) [ ! -e "$d/conf/secrets/asks" ];; *) false;; esac
check $? "one that would ask for a login on a console is refused without one"
echo 'pass word' | ncfg tunnel add "$R/asks.ovpn" --identity ann >/dev/null 2>&1
[ "$(cat "$d/conf/secrets/asks.login" 2>&1)" = "pass word" ] &&
	grep -q 'username = "ann"' "$d/conf/conf.d/asks.conf" && ! grep -q 'pass word' "$d/conf/conf.d/asks.conf"
check $? "and with one, the password is a secret too"
ncfg tunnel add "$R/long.ovpn" >/dev/null 2>&1; [ $? -ne 0 ] && [ ! -e "$d/conf/secrets/long" ]
check $? "one longer than 65536 bytes is refused, not cut"
ncfg tunnel add "$R/work.ovpn" ../up >/dev/null 2>&1; [ $? -ne 0 ] && [ ! -e "$d/conf/up" ]
check $? "and a name that is a path"
ncfg tunnel remove work >/dev/null 2>&1 && ncfg tunnel remove asks >/dev/null 2>&1 &&
	ncfg tunnel remove runs >/dev/null 2>&1 && none
check $? "removing them leaves nothing of either"
stop

start below 'root = "root"; laptop = "any"; view = "any"'
ncfg status >/dev/null 2>&1
check $? "a caller below root is answered"
said=$(ncfg tunnel add "$R/work.ovpn" 2>&1)
case "$said" in *"not permitted"*) none;; *) false;; esac
check $? "  and refused, with nothing kept ($(printf '%.60s' "$said"))"
stop

if [ "$failed" -ne 0 ]; then
	for c in held below; do echo "== $c log"; grep -v observe "$R/$c/log" 2>/dev/null | tail -20; done
fi
exit "$failed"
