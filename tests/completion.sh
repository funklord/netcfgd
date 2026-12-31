#!/bin/bash
# completion.sh -- what Tab offers after `ncfg`, in bash and, where it is
# installed, in zsh.
#
# tool/completion.py holds the scripts to the help; this runs them. A fixture
# configuration has the networks and profiles, and `ncfg` here is one that
# never answers, so an answer that asked the daemon would be a prompt that
# hangs: every one has to come back at once, and the one that may ask (the
# estate's hosts) gives up after a second.
#
# HOW IT STOPS: no loop but over fixed lists; the stub sleeps five seconds
# and nothing waits for it longer than `timeout 1`; the stand-in node ends
# itself after twenty.

set -u
repo=$(cd "$(dirname "$0")/.." && pwd) || exit 1
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
failures=0

check() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "       expected: $3"
		echo "       actual:   $2"
		failures=$((failures + 1))
	fi
}

mkdir -p "$work/etc/conf.d" "$work/etc/profile/work" "$work/bin" "$work/run/fuzznet"
cat > "$work/etc/conf.d/wifi-home.conf" <<'CONF'
network "Home Fiber" {
	ssid = "Home Fiber"
	psk = "@secret:home"
}
network cafe {
}
CONF
printf '#!/bin/sh\necho asked >> "%s/asked"\nsleep 5\n' "$work" > "$work/bin/ncfg"
chmod +x "$work/bin/ncfg"
export LC_ALL=C PATH="$work/bin:$PATH" NCFG_CONFIG_DIR="$work/etc" XDG_RUNTIME_DIR="$work/run"

# shellcheck source=/dev/null
. "$repo/packaging/completion/ncfg"

# What bash offers for the words given, the last being the one at the cursor.
offered() {
	COMP_WORDS=(ncfg "$@")
	COMP_CWORD=$#
	COMPREPLY=()
	_ncfg 2>/dev/null
	printf '%s\n' "${COMPREPLY[@]}" | paste -sd' '
}

SECONDS=0
check "a verb by its beginning" "$(offered wi)" "wifi"
check "the words after it" "$(offered wifi con)" "connect"
check "a saved network, a space in its name escaped" "$(offered wifi connect "")" \
	'Home\ Fiber cafe'
check "and not, once it is in quotes" "$(offered wifi connect '"Ho')" "Home Fiber"
check "an option is not taken for a word" "$(offered --json wifi for)" "forget"
check "nor the value of one" "$(offered --at wifi tun)" "tunnel"
check "the options of \`wifi add\` only there" "$(offered wifi add cafe --hid)" "--hidden"
check "and nowhere else" "$(offered apply --hid)" ""
check "an option's value" "$(offered wifi add cafe --eap t)" "ttls tls"
check "an interface" "$(offered explain interface l | tr ' ' '\n' | grep -x lo)" "lo"
check "a profile" "$(offered profile set wor)" "work"
check "a secret the configuration names" "$(offered secret set "")" "home"
check "another configuration directory" "$(offered --config-dir "$work/none" wifi connect "")" ""
check "a word that is no verb offers nothing" "$(offered nonsense "")" ""
check "a file" "$(offered tunnel add "$work/etc/conf")" "$work/etc/conf.d"
check "no host where this user has no node" "$(offered --at "")" ""
check "nothing has asked ncfg" "$([ -e "$work/asked" ] && echo asked)" ""
check "and none of it took time" "$([ "$SECONDS" -lt 20 ] && echo quick)" "quick"

# With a node of this user's own running, it is asked, and given up on.
if command -v python3 > /dev/null 2>&1; then
	python3 -c 'import socket, sys, time
held = socket.socket(socket.AF_UNIX)
held.bind(sys.argv[1])
held.listen(1)
time.sleep(20)' "$work/run/fuzznet/fuzznetd.sock" &
	node=$!
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		[ -S "$work/run/fuzznet/fuzznetd.sock" ] && break
		sleep 0.3
	done
	SECONDS=0
	check "a node that says nothing offers nothing" "$(offered --at "")" ""
	check "having been asked" "$([ -e "$work/asked" ] && echo asked)" "asked"
	check "and is given up on before it answers" "$([ "$SECONDS" -lt 5 ] && echo soon)" "soon"
	kill "$node"
	wait "$node" 2> /dev/null
fi

if command -v zsh > /dev/null 2>&1; then
	# compadd works in a completion alone, so a function stands in for it and
	# says what it was given.
	said=$(zsh -f -c '
		compadd() { shift; print -r -- "${(j: :)@}" }
		_files() { print -r -- FILES }
		run() { words=(ncfg "$@"); CURRENT=${#words}; PREFIX=${words[-1]}; . "$script" }
		script=$1
		run wifi connect ""
		run wifi add cafe --eap ""
		run tunnel add ""
	' zsh "$repo/packaging/completion/_ncfg" 2>&1)
	check "zsh offers the same" "$said" "$(printf '%s\n' 'Home Fiber cafe' 'peap ttls tls pwd' FILES)"
else
	echo "completion.sh: no zsh here, so _ncfg was not run"
fi

if [ "$failures" -ne 0 ]; then
	echo "completion.sh: $failures failed"
	exit 1
fi
echo "completion.sh: all checks passed"
