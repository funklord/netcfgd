#!/bin/sh
# A workplace's VPN (project.md 10.1215) by the real openconnect, against a real server:
# ocserv, which speaks Cisco's AnyConnect.
#
# WHAT IT HOLDS
#   The whole of it from a configuration: signed in, its address and the networks its server
#   names, a server that takes everything reached outside its own tunnel, a password turned
#   down offered once and not again, a new one that mends it, and `ncfg tunnel`.
#
# WHAT IT NEEDS
#   openconnect, ocserv and openssl. Skips where one is missing, which a machine with no
#   VPN has every reason to be. NCFG_OPENCONNECT and NCFG_OCSERV name them elsewhere.
#   ocserv changes its groups, so a whole range of ids has to be there:
#
#     unshare --map-root-user --map-auto -rnm sh tests/live/openconnect.sh
#
# HOW IT STOPS: every wait is counted, ten or twenty seconds at most; the daemon, the
# server and its network are this script's children and go by their pids, and openconnect
# goes with the process that holds it.
#
# POSIX sh.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	echo "openconnect.sh: skipping: $1"
	exit 0
}
find_program() {
	for place in /usr/sbin /usr/bin /sbin; do
		[ -x "$place/$1" ] && { echo "$place/$1"; return; }
	done
}
openconnect="${NCFG_OPENCONNECT:-$(find_program openconnect)}"
ocserv="${NCFG_OCSERV:-$(find_program ocserv)}"
[ -n "$openconnect" ] || skip "no openconnect"
[ -n "$ocserv" ] || skip "no ocserv to sign in to"
command -v openssl > /dev/null 2>&1 || skip "no openssl to make a certificate with"
command -v ip > /dev/null 2>&1 || skip "no ip(8) to check the result with"
[ -x "$build/ncfg" ] && [ -x "$build/netcfgd" ] || skip "ncfg and netcfgd are not built"
[ "$(id -u)" = 0 ] || skip "needs root, or unshare"
[ "$(awk '{n += $3} END {print (n > 60000)}' /proc/self/gid_map)" = 1 ] ||
	skip "one group id only: unshare --map-root-user --map-auto -rnm"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-openconnect.XXXXXX")
daemon=
server=
far=
cleanup() {
	# The daemon leaves its tunnels up, which is its rule, so the tunnel is taken down first.
	[ -n "$daemon" ] && timeout 10 env NCFG_RUN_DIR="$work/run" "$build/ncfg" tunnel down vpn0 > /dev/null 2>&1
	for one in $daemon $server $far; do
		kill "$one" 2> /dev/null || true
	done
	holder=$(cat "$work/run/openconnect/vpn0.pid" 2> /dev/null || true)
	[ -n "$holder" ] && grep -q "$work" "/proc/$holder/cmdline" 2> /dev/null && kill "$holder"
	sleep 0.3
	rm -rf "$work" 2> /dev/null || { sleep 2; rm -rf "$work"; }
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc/secrets" "$work/run"
chmod 700 "$work/etc/secrets"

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
# `yes` once the condition holds, `no` after twenty seconds of it not holding.
within() {
	waited=0
	until sh -c "$1" > /dev/null 2>&1; do
		waited=$((waited + 1))
		[ "$waited" -gt 200 ] && { echo no; return; }
		sleep 0.1
	done
	echo yes
}
now() { sh -c "$1" > /dev/null 2>&1 && echo yes || echo no; }

# ---- the far side: a router, and the VPN's server behind it -------------------
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vpn.example.test" -keyout "$work/server.key" \
	-out "$work/server.pem" > /dev/null 2>&1
pin="pin-sha256:$(openssl x509 -in "$work/server.pem" -pubkey -noout | openssl pkey -pubin -outform der |
	openssl dgst -sha256 -binary | base64)"
# What `ocpasswd` writes: a name, its groups, and a password by crypt(3).
echo "alice:*:$(openssl passwd -6 wonderland)" > "$work/passwd"
otp=
serve() { # its routes
	cat > "$work/ocserv.conf" <<CONF
auth = "plain[passwd=$work/passwd$otp]"
tcp-port = 4443
run-as-user = root
run-as-group = root
socket-file = $work/ocserv.sock
server-cert = $work/server.pem
server-key = $work/server.key
isolate-workers = false
max-clients = 4
max-same-clients = 4
max-ban-score = 0
device = vpns
ipv4-network = 10.55.0.0/24
ipv6-network = fd55::/64
dns = 10.55.0.1
default-domain = corp.example
keepalive = 32400
dpd = 90
use-occtl = false
pid-file = $work/ocserv.pid
CONF
	printf '%b' "$1" >> "$work/ocserv.conf"
	nsenter --net="/proc/$far/ns/net" "$ocserv" -f -d 2 -c "$work/ocserv.conf" >> "$work/server.log" 2>&1 &
	server=$!
}
unshare -n sleep 300 &
far=$!
[ "$(within "[ \"\$(readlink /proc/$far/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]")" = yes ]
ip link set lo up
ip link add up0 type veth peer name far0
ip link set far0 netns "$far"
nsenter --net="/proc/$far/ns/net" sh -c 'ip link set lo up; ip addr add 192.0.2.1/24 dev far0
	ip link set far0 up; ip addr add 198.51.100.1/32 dev lo; ip addr add 10.99.0.1/32 dev lo'
serve 'route = 10.99.0.0/16\nroute = fd99::/48\n'

# ---- this side ------------------------------------------------------------------
printf 'mistyped7' > "$work/etc/secrets/work"
chmod 600 "$work/etc/secrets/work"
cat > "$work/etc/netcfgd.conf" <<CONF
interface up0 {
	config = "192.0.2.2/24"
	routes = "default via 192.0.2.1"
}
device vpn0 {
	openconnect {
		server = "198.51.100.1:4443"
		username = "alice"
		password = "@secret:work"
		server_pin = "$pin"
	}
}
interface vpn0 {
	config = "reported"
}
CONF
env NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_OPENCONNECT="$openconnect" \
	"$build/netcfgd" > "$work/daemon.log" 2>&1 &
daemon=$!
state="$work/run/openconnect/vpn0.state"
ncfg() { NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" timeout 20 "$build/ncfg" "$@" 2>&1; }
# One line of ocserv's for each time somebody signs in.
logins() { grep -c "to authenticate user (session" "$work/server.log" || true; }

check "a wrong password is turned down" "$(within "grep -q '^ended refused: ' '$state'")" yes
before=$(logins)
check "  after one offer" "$before" 1
sleep 7
check "  and is not offered again" "$(logins)" "$before"
check "  which the plan says" "$(ncfg plan | grep -c 'does not try again by itself')" 1
check "  and the status" "$(ncfg status | grep -c 'the VPN on vpn0 is not up: .*Login failed')" 1
check "  and the password is in nothing anybody can read" \
	"$(grep -rl mistyped7 "$work/run" 2> /dev/null | grep -v '/vpn0.auth$' | wc -l)" 0
check "  nor is its file" "$(stat -c %a "$work/run/openconnect/vpn0.auth")" 600

ncfg tunnel up vpn0 > /dev/null
check "asked for again it is offered once more" "$(within "[ \$(grep -c 'authenticate user (session' '$work/server.log') = 2 ]")" yes
check "  and turned down again" "$(within "grep -q '^ended refused: ' '$state'")" yes

printf 'wonderland' | ncfg secret put work --replace > /dev/null || printf 'wonderland' > "$work/etc/secrets/work"
ncfg reload > /dev/null || true
check "the right one signs in by itself" "$(within "grep -qx up '$state'")" yes
check "  with the address the server gave" \
	"$(within "ip -o -4 addr show dev vpn0 | grep -q '10\\.55\\.0\\.[0-9]*/32'")" yes
check "  and the networks it names" "$(within "ip route show dev vpn0 | grep -q '^10\\.99\\.0\\.0/16'")" yes
check "  IPv6's too" "$(within "ip -6 route show dev vpn0 | grep -q '^fd99::/48'")" yes
check "  its name server by the tunnel" "$(within "ip route show dev vpn0 | grep -q '^10\\.55\\.0\\.1 '")" yes
check "  and nothing else, the default route being the uplink's" \
	"$(ip route show default | grep -c 'dev up0')$(ip route show default | grep -c 'dev vpn0')" 10
check "a host of the workplace answers" "$(within "ping -c 1 -W 1 10.99.0.1")" yes
check "  at the tunnel's packet size" "$([ "$(ip -o link show vpn0 | sed 's/.* mtu \([0-9]*\).*/\1/')" -lt 1500 ] && echo yes)" yes
check "and the plan has nothing left" "$(ncfg plan | grep -c 'nothing to do')" 1

ncfg tunnel down vpn0 > /dev/null
check "ncfg tunnel down signs out" "$(within "! ip link show vpn0")" yes
check "  and leaves no openconnect" "$(within "! pgrep -f '$work/run/openconnect/vpn0.con[f]'")" yes
check "  nor the password" "$(now "[ ! -e '$work/run/openconnect/vpn0.auth' ]")" yes

# ---- a server that takes everything ----------------------------------------------
kill "$server"
wait "$server" 2> /dev/null || true
server=
ncfg tunnel up vpn0 > /dev/null
check "a server that is not there is waited for" "$(within "grep -q '^waiting: ' '$state'")" yes
serve 'route = default\n'
check "  and signed in to once it is" "$(within "grep -qx up '$state'")" yes
check "the default route goes into the tunnel" "$(within "ip route show default | grep -q 'dev vpn0'")" yes
check "  and the server is reached outside it" \
	"$(within "ip route get 198.51.100.1 | grep -q 'via 192\\.0\\.2\\.1 dev up0'")" yes
check "  IPv6 with it" "$(within "ip -6 route get 2001:db8::1 | grep -q 'dev vpn0'")" yes
sleep 2
check "  and it stays up" "$(cat "$state")" up
check "  a host of the workplace answering" "$(within "ping -c 1 -W 1 10.99.0.1")" yes

held=$(cat "$work/run/openconnect/vpn0.pid")
kill -9 "$held"
check "a holder killed outright takes openconnect with it, and is started again" \
	"$(within "[ \$(cat '$work/run/openconnect/vpn0.pid') != $held ] && grep -qx up '$state' && ip route show default | grep -q 'dev vpn0'")" yes
check "  one of them" "$(pgrep -fc "config=$work/run/openconnect/vpn0.con[f]")" 1

# ---- a code from a phone, which a person gives (10.1217) --------------------------
# RFC 4226's own secret and its first code: a counter needs no clock to be right.
echo 'HOTP alice - 3132333435363738393031323334353637383930' > "$work/users.oath"
otp=",otp=$work/users.oath"
kill "$server"
wait "$server" 2> /dev/null || true
server=
ncfg tunnel down vpn0 > /dev/null
sed -i '/password = /d' "$work/etc/netcfgd.conf"
ncfg reload > /dev/null || true
serve 'route = 10.99.0.0/16\n'
sleep 1
ncfg tunnel up vpn0 > /dev/null
check "with no password written, somebody has to sign in" \
	"$(within "grep -qx 'ended sign-in: nobody has signed in yet' '$state'")" yes
check "  which the plan says" "$(ncfg plan | grep -c 'ncfg tunnel login vpn0')" 1
login() { printf "$1" | NCFG_OPENCONNECT="$openconnect" ncfg tunnel login vpn0; }
cat > "$work/stranger" <<'FAKE'
#!/bin/sh
echo "COOKIE='c0okie9'"
echo "CONNECT_URL='https://vpn.example.net/'"
FAKE
chmod 755 "$work/stranger"
check "a session at a stranger's server is refused" "$(NCFG_OPENCONNECT="$work/stranger" ncfg tunnel login vpn0 |
	grep -c 'the sign-in to the VPN on vpn0 is for https://vpn.example.net/')" 1
check "  and not kept, nor its cookie said anywhere" \
	"$(grep -rl c0okie9 "$work/run" "$work/daemon.log" 2> /dev/null | wc -l)" 0
check "what is no such VPN cannot be signed in to" "$(ncfg tunnel login up0 | grep -c 'is not an .openconnect. VPN')" 1
check "a wrong one-time code signs nobody in" "$(login 'wonderland\n000000\n' | grep -c 'not signed in')" 1
check "a password and the code do" "$(login 'wonderland\n755224\n' | grep -c '^signed in; vpn0 is coming up')" 1
check "  and the VPN is up by it" "$(within "grep -qx up '$state' && ping -c 1 -W 1 10.99.0.1")" yes
check "  the session's cookie for root alone" "$(stat -c %a "$work/run/openconnect/vpn0.session")" 600
check "  and the plan has nothing left" "$(within "NCFG_CONFIG_DIR='$work/etc' NCFG_RUN_DIR='$work/run' '$build/ncfg' plan | grep -q 'nothing to do'")" yes
ncfg tunnel down vpn0 > /dev/null
check "turned off, nothing of the sign-in is left" \
	"$(within "! ip link show vpn0 && ! ls '$work/run/openconnect/' | grep -q 'session\\|auth'")" yes

echo
if [ "$failures" -eq 0 ]; then
	echo "openconnect.sh: all checks passed"
else
	echo "openconnect.sh: $failures check(s) failed"
	tail -40 "$work/daemon.log"
	cat "$state" "$work/run/openconnect/vpn0.log" "$work/run/reported/vpn0" 2> /dev/null || true
	tail -20 "$work/server.log"
	exit 1
fi
