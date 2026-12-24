#!/bin/sh
# First-run setup of the test controller and a round trip through UniFi
# Network's Integration API, by the HTTP calls the console's own web UI makes.
# No Ubiquiti account: the setup makes a local owner, as "Proceed Without a UI
# Account" does. Run from the host once `run.sh up` has finished.
#
#     tests/hull/unifi/setup.sh            [HOST] defaults to hull's address
#                                          for the machine `unifi`
#
# Writes, under out/ (ignored by git, mode 600):
#     credentials   the local owner's name and password, made on first use
#     api-key       the Integration API key, made once and reused
#     cert.der      the certificate the console serves, and fingerprint its
#                   SHA-256 over DER and over the public key
#     setup.log     every request and the shape of every answer, secrets cut
#
# Every call is bounded (curl --max-time) and every wait has a ceiling. Each
# call after the first pins the public key the first one saw.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$here/out
mkdir -p "$out"
umask 077
port=${UNIFI_PORT:-11443}
host=${1:-$(hull ps | awk '$1 == "unifi" && $5 == "running" { print $2; exit }')}
[ -n "$host" ] || { echo "setup: no running machine 'unifi' (run.sh up)" >&2; exit 1; }
base=https://$host:$port
log=$out/setup.log
: > "$log"

say() { echo "setup: $*" >&2; echo "# $*" >> "$log"; }
fail() { say "FAILED: $*"; exit 1; }

# Long strings in an answer -- keys, tokens, hashes -- shown by length only.
# A passphrase or password is cut by its key: the Integration API gives a
# broadcast's passphrase back in clear, in the POST's answer and the GET's.
shape() {
	jq -c 'walk(if type == "object" then with_entries(if (.key | test("passphrase|password"; "i")) and (.value | type) == "string" then .value = "<secret>" else . end)
		elif type == "string" and length > 24 then "<\(length) chars>" else . end)' 2>/dev/null || cat
}

# call METHOD PATH [BODY] -- prints the body, sets $status; logs both.
pin=
call() {
	method=$1 path=$2 body=${3:-}
	set -- -ks --max-time "${max_time:-60}" -X "$method" -D "$out/headers" -o "$out/body" -w '%{http_code}' \
		-H 'Accept: application/json'
	[ -z "$pin" ] || set -- "$@" --pinnedpubkey "sha256//$pin"
	[ -z "${api_key:-}" ] || set -- "$@" -H "X-API-KEY: $api_key"
	[ -z "${csrf:-}" ] || set -- "$@" -b "$out/cookies" -H "X-CSRF-Token: $csrf"
	[ -z "$body" ] || set -- "$@" -H 'Content-Type: application/json' --data-binary "$body"
	status=$(curl "$@" -c "$out/cookies" "$base$path") || status=000
	{
		echo "> $method $path"
		[ -z "$body" ] || echo "$body" | jq -c '(.. | objects | select(has("password") or has("passphrase"))) |= with_entries(if .key == "password" or .key == "passphrase" then .value = "<secret>" else . end)'
		echo "< $status"
		shape < "$out/body"
		echo
	} >> "$log"
	cat "$out/body"
}

expect() { [ "$status" = "$1" ] || fail "$method $path answered $status, not $1: $(head -c 400 "$out/body")"; }

# --- the certificate, before anything is sent
openssl s_client -connect "$host:$port" -servername unifi.local < /dev/null 2> /dev/null \
	| openssl x509 -outform DER > "$out/cert.der" || fail "no certificate from $base"
der=$(sha256sum < "$out/cert.der" | cut -d' ' -f1)
pin=$(openssl x509 -inform DER -in "$out/cert.der" -pubkey -noout | openssl pkey -pubin -outform DER \
	| openssl dgst -sha256 -binary | base64)
subject=$(openssl x509 -inform DER -in "$out/cert.der" -noout -subject)
printf 'sha256-der=%s\nsha256-spki-base64=%s\n%s\n' "$der" "$pin" "$subject" > "$out/fingerprint"
say "certificate $subject, SHA-256 (DER) $der"

# --- the console answering, and ready: it serves /api/system before setup,
# saying deviceState notReady while unifi-core starts. A setup posted then
# took over 60 s to answer and was set up all the same, so it waits for
# notSetup (or setup, settled) first.
t0=$(date +%s)
i=0
state=
until call GET /api/system > /dev/null && [ "$status" = 200 ] \
	&& state=$(jq -r .deviceState "$out/body") && { [ "$state" = notSetup ] || [ "$state" = setup ]; }; do
	i=$((i + 5)); [ $i -lt 900 ] || fail "/api/system did not say notSetup or setup in 900 s (status $status, deviceState $state)"
	sleep 5
done
say "the console is ready $(( $(date +%s) - t0 )) s after this script began asking"
# Before setup it says isSetup false and all about itself; once set up it
# says neither to a caller not logged in, so a missing isSetup is true.
is_setup=$(jq -r 'if has("isSetup") then .isSetup else true end' "$out/body")
say "the console answers; isSetup=$is_setup, deviceState=$(jq -r .deviceState "$out/body")"

# --- the local owner
[ -f "$out/credentials" ] || printf 'username=netcfgd\npassword=%s\n' "$(openssl rand -base64 24 | tr -d '/+=')Aa1!" > "$out/credentials"
. "$out/credentials"
login=$(jq -nc --arg u "$username" --arg p "$password" '{username: $u, password: $p, rememberMe: false, token: ""}')
if [ "$is_setup" = false ]; then
	# A console not yet set up has no key of ours, whatever a file says.
	rm -f "$out/api-key"
	# What the wizard posts once "Proceed Without a UI Account" is chosen:
	# a name, a username and password, and no ssoUser. updateFirmware false,
	# or it checks Ubiquiti for an update first.
	setup=$(jq -nc --arg u "$username" --arg p "$password" \
		'{name: "netcfgd-test", username: $u, password: $p, timezone: "UTC", country: 752,
		  updateFirmware: false, sendDiagnostics: false}')
	max_time=300
	call POST /api/setup "$setup" > /dev/null
	max_time=
	expect 200
	say "set up with the local owner '$username'"
else
	call POST /api/auth/login "$login" > /dev/null
	expect 200
	say "logged in as '$username'"
fi
csrf=$(awk 'tolower($1) == "x-updated-csrf-token:" || tolower($1) == "x-csrf-token:" { print $2 }' "$out/headers" | tr -d '\r' | tail -1)
[ -n "$csrf" ] || fail "no CSRF token in the answer to the login"
call GET /api/system > /dev/null; expect 200
say "UniFi OS Server $(jq -r .hardware.firmwareVersion "$out/body"), named '$(jq -r .name "$out/body")'"

# --- the API key, the console's Integrations page's way
if [ -f "$out/api-key" ]; then
	api_key=$(cat "$out/api-key")
else
	call POST /proxy/users/api/v2/user/self/keys '{"name":"netcfgd-test"}' > /dev/null
	expect 200
	jq -r .data.full_api_key "$out/body" > "$out/api-key"
	api_key=$(cat "$out/api-key")
	say "made API key '$(jq -r .data.name "$out/body")', id $(jq -r .data.id "$out/body")"
fi
csrf=
rm -f "$out/cookies"

# --- the Integration API, by the key alone
api=/proxy/network/integration/v1
i=0
# While UniFi Network is still starting, this path answers 200 with the
# console's HTML page, not an error: so it is ready when the answer is JSON
# naming a version.
until call GET $api/info > /dev/null && [ "$status" = 200 ] \
	&& jq -e .applicationVersion "$out/body" > /dev/null 2>&1; do
	i=$((i + 5)); [ $i -lt 600 ] || fail "$api/info did not answer 200 in 600 s"
	sleep 5
done
say "UniFi Network $(jq -r .applicationVersion "$out/body"), ready $(( $(date +%s) - t0 )) s after the console first answered"

call GET $api/sites > /dev/null; expect 200
site=$(jq -r '.data[] | select(.internalReference == "default") | .id' "$out/body")
[ -n "$site" ] || fail "no site with internalReference default"
say "site default is $site"

# What an earlier run left, by name: one killed between its POST and its
# DELETE leaves VLAN 10 taken, and the next POST is refused as a conflict.
call GET "$api/sites/$site/wifi/broadcasts?limit=200" > /dev/null; expect 200
for id in $(jq -r '.data[] | select(.name == "netcfgd-test") | .id' "$out/body"); do
	say "removing the broadcast an earlier run left, $id"
	call DELETE $api/sites/$site/wifi/broadcasts/$id > /dev/null; expect 200
done
call GET "$api/sites/$site/networks?limit=200" > /dev/null; expect 200
for id in $(jq -r '.data[] | select(.name == "netcfgd-vlan10") | .id' "$out/body"); do
	say "removing the network an earlier run left, $id"
	call DELETE $api/sites/$site/networks/$id > /dev/null; expect 200
done

# What this run made, removed however it ends.
network_id= wifi_id=
cleanup() {
	[ -z "$wifi_id" ] || call DELETE $api/sites/$site/wifi/broadcasts/$wifi_id > /dev/null || true
	[ -z "$network_id" ] || call DELETE $api/sites/$site/networks/$network_id > /dev/null || true
}
trap cleanup EXIT

network=$(jq -nc '{management: "UNMANAGED", name: "netcfgd-vlan10", enabled: true, vlanId: 10}')
call POST $api/sites/$site/networks "$network" > /dev/null; expect 201
network_id=$(jq -r .id "$out/body")
call GET $api/sites/$site/networks/$network_id > /dev/null; expect 200
[ "$(jq -r '"\(.management) \(.vlanId) \(.name)"' "$out/body")" = "UNMANAGED 10 netcfgd-vlan10" ] \
	|| fail "the network read back is not the one made: $(shape < "$out/body")"
say "network $network_id: UNMANAGED, VLAN 10"

passphrase=$(openssl rand -hex 12)
wifi=$(jq -nc --arg n "$network_id" --arg p "$passphrase" '{
	type: "STANDARD", name: "netcfgd-test", enabled: true,
	network: {type: "SPECIFIC", networkId: $n},
	securityConfiguration: {type: "WPA2_PERSONAL", passphrase: $p, fastRoamingEnabled: false},
	broadcastingFrequenciesGHz: [2.4, 5],
	hideName: false, clientIsolationEnabled: false, uapsdEnabled: false,
	multicastToUnicastConversionEnabled: false, arpProxyEnabled: false,
	bssTransitionEnabled: true, advertiseDeviceName: false,
	channel2gLockedTo6: false, dtimPeriod2gLockedTo3: false}')
call POST $api/sites/$site/wifi/broadcasts "$wifi" > /dev/null; expect 201
wifi_id=$(jq -r .id "$out/body")
call GET $api/sites/$site/wifi/broadcasts/$wifi_id > /dev/null; expect 200
[ "$(jq -r '"\(.securityConfiguration.type) \(.network.networkId)"' "$out/body")" = "WPA2_PERSONAL $network_id" ] \
	|| fail "the broadcast read back is not the one made: $(shape < "$out/body")"
say "WiFi broadcast $wifi_id: WPA2_PERSONAL on $network_id"

call DELETE $api/sites/$site/wifi/broadcasts/$wifi_id > /dev/null
expect 200
call DELETE $api/sites/$site/networks/$network_id > /dev/null
expect 200
call GET $api/sites/$site/networks/$network_id > /dev/null; expect 404
call GET $api/sites/$site/wifi/broadcasts/$wifi_id > /dev/null; expect 404
wifi_id= network_id=
say "both deleted, and each now answers 404"
rm -f "$out/body" "$out/headers"
say "passed; the log is $log"
