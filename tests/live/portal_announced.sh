#!/bin/sh
# A network that says with its lease where to sign in (project.md 10.1168).
#
# dnsmasq hands out DHCP option 114 (RFC 8910) to netcfgd's own udhcpc over a
# veth pair, and an HTTPS server of a few lines answers RFC 8908's question:
# held back, and then not. The configuration names no `portal_check`, which is
# the point. Its certificate is signed by an authority made here and bind-mounted
# over the system's list, so the check of it is the real one: the same server is
# asked with that authority missing, and must not be believed.
#
# Runs in a user, mount and network namespace of its own; nothing on the machine
# changes. HOW IT STOPS: every wait is a count of 0.5 s looks, every process
# started is under `timeout` and killed by pid at the end.
set -eu
PATH="$PATH:/usr/sbin:/sbin"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "portal_announced.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "portal_announced.sh: skipping: $1"
	exit 0
}
for tool in ip dnsmasq openssl python3 busybox newuidmap; do
	command -v $tool >/dev/null 2>&1 || skip "no $tool"
done
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"
trusted=/etc/ssl/certs/ca-certificates.crt
[ -f "$trusted" ] || skip "no $trusted to put this test's authority over"
if [ -z "${NCFG_PORTAL_NS:-}" ]; then
	NCFG_PORTAL_NS=1
	export NCFG_PORTAL_NS
	# --map-auto: dnsmasq drops to another group, as dhcp.sh says.
	unshare --map-root-user --map-auto --mount --net true 2>/dev/null ||
		skip "no user namespace with a range of ids"
	exec unshare --map-root-user --map-auto --mount --net -- sh "$0" "$@"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-announced.XXXXXX")
case "$work" in */ncfg-announced.?*) ;; *) echo "odd scratch $work"; exit 1 ;; esac
pids=
cleanup() {
	for pid in $pids; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	# The client netcfgd started, by the pid file it was given.
	kill "$(cat "$work/run/udhcpc/cli0.pid" 2>/dev/null)" 2>/dev/null || true
	umount "$trusted" /etc/hosts 2>/dev/null || true
	sleep 0.5
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc" "$work/run" "$work/bin" "$work/wpa"
chmod 755 "$work"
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

# ------------------------------------------------------- the network's side
ip link set lo up
ip link add srv0 type veth peer name cli0
ip addr add 10.9.9.1/24 dev srv0
ip link set srv0 up
(
	cd "$work"
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca.key -out ca.crt \
		-subj "/CN=netcfgd test authority" 2>/dev/null
	openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=wifi.test" 2>/dev/null
	echo "subjectAltName=DNS:wifi.test" > srv.ext
	openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
		-extfile srv.ext -out srv.crt 2>/dev/null
)
{ echo "127.0.0.1 localhost"; echo "10.9.9.1 wifi.test other.test"; } > "$work/hosts"
mount --bind "$work/hosts" /etc/hosts
cat > "$work/api.py" <<'PY'
import http.server, json, os, ssl, sys
work = sys.argv[1]
class api(http.server.BaseHTTPRequestHandler):
	def do_GET(self):
		held = os.path.exists(work + "/held")
		body = json.dumps({"captive": held, "user-portal-url": "https://wifi.test/in?room=12&lang=en"}).encode()
		with open(work + "/asked", "a") as asked:
			asked.write("%s %s\n" % (self.path, self.headers.get("Accept")))
		self.send_response(200)
		self.send_header("Content-Type", "application/captive+json")
		self.send_header("Content-Length", str(len(body)))
		self.end_headers()
		self.wfile.write(body)
	def log_message(self, *args):
		pass
server = http.server.ThreadingHTTPServer(("10.9.9.1", 8443), api)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(work + "/srv.crt", work + "/srv.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
timeout 270 python3 -I "$work/api.py" "$work" > "$work/api.log" 2>&1 &
pids="$pids $!"
serve() { # $1 the address the lease announces
	timeout 270 dnsmasq --no-daemon --port=0 --interface=srv0 --bind-interfaces \
		--dhcp-range=10.9.9.50,10.9.9.90,255.255.255.0,120 --dhcp-authoritative \
		--dhcp-option=114,"$1" --dhcp-option=43,ANDROID_METERED --dhcp-leasefile="$work/leases" --conf-file=/dev/null \
		> "$work/dnsmasq.log" 2>&1 &
	dnsmasq=$!
	pids="$pids $dnsmasq"
}

# ------------------------------------------------------- this machine's
# busybox alone, so the client is udhcpc and not a dhcpcd this machine has.
for tool in ip busybox sh cat mv rm mkdir printf; do
	ln -s "$(command -v $tool)" "$work/bin/$tool" 2>/dev/null || true
done
cat > "$work/etc/netcfgd.conf" <<'CONF'
interface cli0 {
	config = "dhcp"
}
CONF
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" NCFG_WPA_CTRL_DIR="$work/wpa"
export NCFG_RESOLV_CONF="$work/resolv.conf"
start() {
	PATH="$work/bin" "$(command -v timeout)" 270 "$build/netcfgd" --fuzznet-dir "" \
		> "$work/daemon.log" 2>&1 &
	daemon=$!
	pids="$pids $daemon"
}
portal_said() {
	"$build/ncfg" status --json 2>/dev/null | python3 -I -c 'import json,sys
c = (json.load(sys.stdin).get("connectivity") or {})
print((c.get("portal") or {}).get("url", ""))' 2>/dev/null || true
}
until_said() { # $1 what the verdict's url is to be, $2 looks of half a second
	n=0
	while [ "$(portal_said)" != "$1" ] && [ $n -lt "$2" ]; do sleep 0.5; n=$((n + 1)); done
}

# First with an authority nobody here knows: the answer is not believed.
touch "$work/held"
serve https://wifi.test:8443/api
start
n=0
while ! grep -qs 'could not be checked' "$work/daemon.log" && [ $n -lt 60 ]; do sleep 0.5; n=$((n + 1)); done
check "a server no authority vouches for is not believed" "$(portal_said)" ""
check "  nor asked anything" "$(cat "$work/asked" 2>/dev/null | wc -l)" 0
check "  and the log says why" \
	"$(grep -c "cli0 could not be checked: TLS with the network's sign-in service" "$work/daemon.log" | sed 's/^[1-9][0-9]*$/some/')" some
check "the lease's option 114 is in the report" \
	"$(sed -n 's/^portal=//p' "$work/run/reported/cli0" 2>/dev/null)" https://wifi.test:8443/api

check "  and option 43 of a phone sharing its connection" \
	"$(sed -n 's/^metered=//p' "$work/run/reported/cli0" 2>/dev/null)" yes

mount --bind "$work/ca.crt" "$trusted"
until_said "https://wifi.test/in?room=12&lang=en" 60
check "vouched for, the network's own page to sign in at is the one to open" "$(portal_said)" \
	"https://wifi.test/in?room=12&lang=en"
check "  asked as RFC 8908 has it" "$(head -1 "$work/asked" 2>/dev/null)" "/api application/captive+json"
check "  with nothing about a portal configured" "$(grep -c portal "$work/etc/netcfgd.conf" || true)" 0

rm "$work/held"
until_said "" 80
check "signed in, it is said no more" "$(portal_said)" ""
check "  and the log says so" \
	"$(grep -c 'cli0: the captive portal lets traffic through now' "$work/daemon.log" || true)" 1

# Turned off, nothing is asked, whatever the network announces.
kill "$daemon"; wait "$daemon" 2>/dev/null || true
touch "$work/held"
rm -f "$work/asked"
cat >> "$work/etc/netcfgd.conf" <<'CONF'
device cli0 {
	wifi {
		portal_check = "none"
	}
}
CONF
start
n=0
while ! grep -q '^portal=' "$work/run/reported/cli0" 2>/dev/null && [ $n -lt 40 ]; do sleep 0.5; n=$((n + 1)); done
sleep 8
check "with \`portal_check = \"none\"\` the network is not asked" \
	"$(cat "$work/asked" 2>/dev/null | wc -l)" 0

if [ $failures -ne 0 ]; then
	echo "== daemon"; tail -25 "$work/daemon.log"
	echo "== dnsmasq"; tail -8 "$work/dnsmasq.log"
	echo "== api"; tail -5 "$work/api.log"
	echo "portal_announced.sh: $failures check(s) failed"
	exit 1
fi
echo "portal_announced.sh: all checks passed"
