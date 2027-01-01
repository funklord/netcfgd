#!/bin/sh
# The dynamic DNS hook, against a service that is a few lines of Python.
#
#     sh tests/live/dynamic_dns.sh
#
# No root. What runs is the shipped example with its four lines filled in, and
# curl; what is faked is the service, on 127.0.0.1. That a real service reads
# the request as this one does is dyndns2's word and not shown here.

set -eu

repo=$(cd "$(dirname "$0")/../.." && pwd)

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "dynamic_dns.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "dynamic_dns.sh: skipping: $1"
	exit 0
}

command -v python3 >/dev/null 2>&1 || skip "python3 is not installed"
command -v curl >/dev/null 2>&1 || skip "curl is not installed"

work=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server" 2>/dev/null; rm -rf "$work"' EXIT
trap 'exit 1' HUP INT PIPE TERM
fails=0

# In a namespace of its own the loopback starts down; elsewhere it is up already.
ip link set lo up 2>/dev/null || true

cat >"$work/service.py" <<'PY'
import base64, http.server, sys
work = sys.argv[1]
class Service(http.server.BaseHTTPRequestHandler):
	def do_GET(self):
		who = self.headers.get("Authorization", "")
		who = base64.b64decode(who[6:]).decode() if who.startswith("Basic ") else "-"
		with open(work + "/asked", "a") as asked:
			asked.write(self.path + " " + who + "\n")
		with open(work + "/answer") as answer:
			body = answer.read().encode()
		self.send_response(200)
		self.send_header("Content-Length", str(len(body)))
		self.end_headers()
		self.wfile.write(body)
	def log_message(self, *a):
		pass
served = http.server.HTTPServer(("127.0.0.1", 0), Service)
with open(work + "/port.new", "w") as port:
	port.write(str(served.server_port))
import os
os.rename(work + "/port.new", work + "/port")
served.serve_forever()
PY
echo "good" >"$work/answer"
timeout 120 python3 "$work/service.py" "$work" &
server=$!
tries=0
while [ ! -s "$work/port" ]; do
	tries=$((tries + 1))
	[ "$tries" -lt 100 ] || { echo "dynamic_dns.sh: the service did not start" >&2; exit 1; }
	sleep 0.1
done
port=$(cat "$work/port")

# The operator's four lines, a password with what curl's syntax and sed's mind.
sed -e "s|^HOST=''|HOST='home.example.net'|" \
	-e "s|^URL=''|URL='http://127.0.0.1:$port/nic/update?hostname=@HOST@\&myip=@IP@'|" \
	-e "s|^USER=''|USER='me'|" -e "s|^PASSWORD=''|PASSWORD='a\"b\\\\c \&d'|" \
	-e 's/^for wait in .*/for wait in 0 0; do/' \
	"$repo/packaging/hook/dynamic-dns.example" >"$work/hook"

run() {
	: >"$work/asked"
	status=0
	NCFG_IFACE=wan0 NCFG_ADDR=$1 DYNAMIC_DNS_STATE="$work/state" \
		timeout 60 sh "$work/hook" 2>"$work/said" || status=$?
}

check() {
	if [ "$2" = "$3" ]; then
		echo "ok: $1"
	else
		fails=$((fails + 1))
		echo "FAILED: $1"
		printf '  expected: %s\n  got:      %s\n' "$3" "$2"
	fi
}

who='me:a"b\c &d'
run 203.0.113.7/24
check "a public address is sent, with the password" "$status $(cat "$work/asked")" \
	"0 /nic/update?hostname=home.example.net&myip=203.0.113.7 $who"
run 203.0.113.7/24
check "the same address is not sent again" "$status $(cat "$work/asked")" "0 "
run 2001:db8::7/64
check "an IPv6 address is kept apart" "$status $(cat "$work/asked")" \
	"0 /nic/update?hostname=home.example.net&myip=2001:db8::7 $who"
run 203.0.113.7/24
check "and does not have the IPv4 one sent again" "$status $(cat "$work/asked")" "0 "
for private in 192.168.1.4/24 10.1.2.3/8 172.31.0.2/16 100.64.3.4/10 169.254.1.1/16 fe80::1/64 fd00::1/8; do
	run "$private"
	check "$private is left for the service to see" "$status $(cat "$work/asked")" \
		"0 /nic/update?hostname=home.example.net&myip= $who"
done
echo "badauth" >"$work/answer"
run 203.0.113.8/24
check "a refusal is asked once and fails" "$status $(wc -l <"$work/asked" | tr -d ' ')" "1 1"
echo "911" >"$work/answer"
run 203.0.113.8/24
check "a service in trouble is asked again" "$status $(wc -l <"$work/asked" | tr -d ' ')" "1 2"
echo "good 203.0.113.8" >"$work/answer"
run 203.0.113.8/24
check "an address that failed is sent the next time" "$status $(wc -l <"$work/asked" | tr -d ' ')" "0 1"
if grep -q 'a"b' "$work/said"; then said=yes; else said=no; fi
check "the password is not in what is said" "$said" no
check "what is kept is for its owner alone" "$(stat -c %a "$work/state" "$work/state/wan0.4" | tr '\n' ' ')" "700 600 "
: >"$work/asked"
status=0
timeout 20 sh "$repo/packaging/hook/dynamic-dns.example" 2>/dev/null || status=$?
check "as shipped it sends nothing and says so" "$status" 1

[ "$fails" -eq 0 ] || { echo "dynamic_dns.sh: $fails failed"; exit 1; }
echo "dynamic_dns.sh: every check passed"
