#!/bin/sh
# wifi_code.sh -- `ncfg wifi code`: a network as the code a phone joins by, and
# who is refused one (project.md 10.1156). Run by `make test`.
#
# The passphrase in a code is `secret_get`'s to give, which 0328 opens to the
# `root` tier alone and never from off the machine. So the same daemon and the
# same configuration are asked twice by the same caller, who is not root: once
# holding `root`, once holding everything below it, and the second is refused the
# network with a passphrase and still given the open one, which has nothing to
# hide.
#
# HOW IT STOPS: everything is in one user and network namespace under `timeout -k
# 2 80`; the two daemons are under `timeout -k 2 30` and ended by pid, every wait
# is a count of looks. The directory is mktemp's, checked by shape, and removed.
here=$(cd "$(dirname "$0")/.." && pwd)
if [ "$1" != inside ]; then
	# Not mapped to root: root is given everything, and there would be no refusal.
	if ! unshare -Un --map-user=1000 --map-group=1000 true 2>/dev/null; then
		echo "wifi_code: no user namespaces here, so nothing was looked at"
		exit 1
	fi
	exec timeout -k 2 80 unshare -Un --map-user=1000 --map-group=1000 sh "$0" inside
fi
T=/dev/shm
[ -d "$T" ] && [ -w "$T" ] || T=/tmp
R=$(mktemp -d "$T/ncc.XXXXXX") || exit 1
case "$R" in "$T"/ncc.?*) ;; *) echo "wifi_code: odd scratch $R"; exit 1;; esac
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
	cat > "$d/conf/netcfgd.conf" <<CONF
global { control { $2 } }
network "Guest" {
	wifi { psk = "@secret:guest" }
}
network "Attic" {
	wifi {
		open = true
	}
	hidden = true
}
network "work" {
	wifi {
		eap = "peap"
		identity = "ann"
		password = "@secret:work"
	}
}
network "agent" {
	wifi { psk = "@secret:pass:home/wifi" }
}
device wlan0 { }
access_point "Cafe; au\\\\lait" {
	device = "wlan0"
	wifi {
		psk = "@secret:cafe"
		proto = "wpa2"
	}
	key "ann" { passphrase = "@secret:ann" }
}
CONF
	printf 'cafe:au;lait' > "$d/conf/secrets/guest"
	printf 'served,here' > "$d/conf/secrets/cafe"
	printf 'anns own one' > "$d/conf/secrets/ann"
	printf 'WORKSECRET' > "$d/conf/secrets/work"
	chmod 600 "$d/conf/secrets/"*
	NCFG_WPA_CTRL_DIR="$d/wpa" timeout -k 2 30 "$here/netcfgd" --run-dir "$d/run" \
		--config-dir "$d/conf" --no-apply-on-start --fuzznet-dir "" > "$d/log" 2>&1 &
	pid=$!
	n=0
	until ncfg status > /dev/null 2>&1 || [ $n -gt 40 ]; do sleep 0.25; n=$((n + 1)); done
}
ncfg() { timeout 10 "$here/ncfg" "$@" --run-dir "$d/run" --config-dir "$d/conf"; }
stop() { kill -TERM "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; pid=; }
# The code in what `share --json $@` said, with JSON's own escapes gone.
code_of() { ncfg wifi code "$@" --json 2>&1 | python3 -I -c '
import json, sys
said = sys.stdin.read()
print(json.loads(said)["code"] if said.startswith("{") else said.strip())'; }

start held 'root = "any"'
got=$(code_of Guest)
[ "$got" = 'WIFI:T:WPA;S:Guest;P:cafe\:au\;lait;;' ]
check $? "a saved network is a code, its passphrase escaped ($got)"
got=$(code_of Attic)
[ "$got" = 'WIFI:T:nopass;S:Attic;H:true;;' ]
check $? "a hidden open one says both ($got)"
got=$(code_of 'Cafe; au\lait')
[ "$got" = 'WIFI:T:WPA;S:Cafe\; au\\lait;P:served\,here;;' ]
check $? "an access point this machine runs too, its name escaped ($got)"
got=$(code_of 'Cafe; au\lait' ann)
[ "$got" = 'WIFI:T:WPA;S:Cafe\; au\\lait;P:anns own one;;' ]
check $? "and one of its own passwords, by name ($got)"
ncfg wifi code Guest > "$R/drawn" 2>&1 && [ "$(grep -c '█' "$R/drawn")" -gt 10 ] &&
	grep -q 'has that too' "$R/drawn" && ! grep -q 'lait' "$R/drawn"
check $? "on a terminal it is drawn, and the passphrase not spelled out"
ncfg wifi code work > "$R/said" 2>&1
[ $? -ne 0 ] && grep -q '802.1X' "$R/said" && ! grep -q WORKSECRET "$R/said"
check $? "a login is refused in words"
ncfg wifi code agent > "$R/said" 2>&1
[ $? -ne 0 ] && grep -q "\`pass\` provider" "$R/said"
check $? "and a passphrase another program keeps"
ncfg wifi code Nobody > "$R/said" 2>&1
[ $? -ne 0 ] && grep -q 'there is .*Guest' "$R/said"
check $? "a name there is none of is answered with those there are"
ncfg wifi code Guest --at node > "$R/said" 2>&1
[ $? -ne 0 ] && grep -q 'only on the machine that holds it' "$R/said"
check $? "and with --at it is refused, whatever that host opens"
stop

start below 'root = "root"; laptop = "any"; view = "any"'
ncfg status > /dev/null 2>&1
check $? "a caller below root is answered"
ncfg wifi code Guest --json > "$R/said" 2>&1
[ $? -ne 0 ] && grep -q 'not permitted' "$R/said" && ! grep -q 'WIFI:\|lait' "$R/said"
check $? "  and refused a code with a passphrase ($(cut -c1-60 "$R/said"))"
got=$(code_of Attic)
[ "$got" = 'WIFI:T:nopass;S:Attic;H:true;;' ]
check $? "  and given one that has none"
stop

[ $failed -eq 0 ] || for c in held below; do echo "== $c log"; grep -v observe "$R/$c/log" | tail -20; done
exit $failed
