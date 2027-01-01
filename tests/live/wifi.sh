#!/bin/sh
# The wireless path end to end: config file, daemon, control socket, real
# wpa_supplicant. Run by `make live` inside `unshare -rn`.
#
# What this covers that the Rust tests do not is the joins between the pieces
# -- the compiler producing a network the daemon can find, the daemon's
# response type surviving serde, the CLI rendering what comes back. Each of
# those was correct in isolation and one of them was not correct in the
# assembly, which is the whole argument for this file existing.
#
# The `wired` driver on loopback stands in for a radio. Association is the one
# thing it cannot cover; that needs mac80211_hwsim.
#
# POSIX sh, not bash: this runs wherever the project does.

set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build="${NCFG_LIVE_BUILD:-$repo/c}"
export build

# **The C port's reconcile loop runs by default now** (0265), so this probe
# finds nothing and `daemon_flags` stays empty. It is kept rather than deleted
# because it is asked of the binary rather than inferred from the path: a build
# from before that decision still needs the flag, and one that never had it --
# the Rust daemon, which would refuse the option -- is left exactly as it was.
# The probe is dead weight the day nobody builds such a daemon any more.
daemon_flags=
if "$build/netcfgd" --help 2>&1 | grep -q -- '--try-the-c-daemon'; then
	daemon_flags=--try-the-c-daemon
fi
export daemon_flags
supplicant=
for candidate in /usr/sbin /sbin /usr/local/sbin /usr/bin; do
	if [ -x "$candidate/wpa_supplicant" ]; then
		supplicant="$candidate/wpa_supplicant"
		break
	fi
done

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "wifi.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "wifi.sh: skipping: $1"
	exit 0
}

[ -n "$supplicant" ] || skip "wpa_supplicant is not installed"
[ -x "$build/netcfgd" ] || skip "netcfgd is not built"

# Short, because a unix socket path has to fit in SUN_LEN (108 bytes) and a
# path under the usual scratch directories does not.
work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-live.XXXXXX")
cleanup() {
	[ -n "${daemon:-}" ] && kill "$daemon" 2>/dev/null
	[ -n "${radio:-}" ] && kill "$radio" 2>/dev/null
	[ -n "${relay:-}" ] && kill "$relay" 2>/dev/null
	# **Waited for, not just signalled**: `kill` returns before the child has
	# stopped writing, and the `rm` below then races it (doc/journal.md 10.476).
	wait "${daemon:-}" 2>/dev/null || true
	wait "${radio:-}" 2>/dev/null || true
	wait "${relay:-}" 2>/dev/null || true
	# Retry: a signalled daemon writes on its way out, so a single `rm -rf`
	# races the process the lines above have just asked to stop. A trap that
	# exits non-zero fails the whole run after every check has passed, which is
	# how this surfaced -- three times, in three different scripts.
	waited=0
	while [ -d "$work" ]; do
		rm -rf "$work" 2>/dev/null && break
		waited=$((waited + 1))
		[ "$waited" -gt 50 ] && break
		sleep 0.1
	done
	if [ -d "$work" ]; then
		echo "note: $work outlived five seconds of trying to remove it" >&2
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

mkdir -p "$work/etc/secrets" "$work/run" "$work/ctrl" "$work/relay"
cat > "$work/etc/netcfgd.conf" <<'CONF'
device lo {
	wifi {
		backend     = "wpa_supplicant"
		autoconnect = true
		regdom      = "SE"
	}
}

network "HomeFiber" {
	wifi   { psk = "@secret:HomeFiber"; proto = "wpa3" }
	bssid  = "02:00:00:00:00:09"
	metric = 100
	config = "dhcp"
}

# **Office is here for what HomeFiber does not send**: WPA2's settings, a
# hidden network's active scan, and roaming among two access points, which is
# `bssid_accept` and `bgscan`. tool/supplicant_coverage_gate.py reads this
# file for the settings a real supplicant was shown, so a setting netcfgd
# sends that no check here reads back fails the build until one does.
network "Office" {
	hidden = true
	bssid  = ["02:00:00:00:00:01", "02:00:00:00:00:02"]
	wifi   { psk = "@secret:Office"; proto = "wpa2"; roam { } }
	config = "dhcp"
}

# **Corp is EAP-TLS**, the one method whose certificate and key are files the
# supplicant opens: it takes the paths when the network is loaded and opens
# them only to authenticate, so empty files are enough to read the paths back.
network "Corp" {
	wifi {
		eap         = "tls"
		identity    = "you@corp.example"
		client_cert = "/NCFG_WORK/certs/you.pem"
		private_key = "/NCFG_WORK/certs/you.key"
	}
	config = "dhcp"
}

network "Cafe" {
	wifi   { open = true }
	config = "dhcp"
}
CONF
printf 'hunter2hunter2' > "$work/etc/secrets/HomeFiber"
chmod 600 "$work/etc/secrets/HomeFiber"
mkdir -p "$work/certs"
: > "$work/certs/you.pem"
: > "$work/certs/you.key"
sed "s|/NCFG_WORK|$work|" "$work/etc/netcfgd.conf" > "$work/etc/netcfgd.conf.new"
mv "$work/etc/netcfgd.conf.new" "$work/etc/netcfgd.conf"
printf 'officeofficeoffice' > "$work/etc/secrets/Office"
chmod 600 "$work/etc/secrets/Office"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
export NCFG_WPA_CTRL_DIR="$work/relay"
# **Isolated from the host's NetworkManager state.** netcfgd refuses to start a
# supplicant on an interface another manager claims, and it learns that from the
# files NM leaves under `/run/NetworkManager/devices/<ifindex>`. On a developer
# machine those exist for real interfaces -- including `lo`, index 1 -- so
# without this a test would read the host's NM and be refused for reasons that
# have nothing to do with what it is testing. `displace.sh` points this at a
# tree it populates on purpose; everything else points it at an empty one.
mkdir -p "$work/runroot"
export NCFG_RUN_ROOT="$work/runroot"
ncfg="$build/ncfg"
cli="$supplicant"
cli="${supplicant%wpa_supplicant}wpa_cli"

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
contains() {
	case "$2" in
	*"$3"*) echo "ok   $1" ;;
	*)
		echo "FAIL $1"
		echo "       expected to contain: $3"
		echo "       actual:              $2"
		failures=$((failures + 1))
		;;
	esac
}

"$supplicant" -Dwired -i lo -C "$work/ctrl" >/dev/null 2>&1 &
radio=$!
waited=0
while [ ! -e "$work/ctrl/lo" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && skip "no control socket appeared (CAP_NET_ADMIN?)"
	sleep 0.1
done

# **A relay, for the one thing the `wired` driver cannot say.** It lists no
# management cipher, and netcfgd asks no protected frames of a radio that has
# none (10.1037): WPA3 is refused and WPA2 goes without. Both are what is to
# happen, and leave nothing to read back. So every request goes through here to
# the real supplicant unchanged, but the question which ciphers there are, which
# is answered as by a radio that has them once `$work/cmac` exists.
python3 -I - "$work/ctrl/lo" "$work/relay/lo" "$work" <<'PY' &
import os, select, socket, sys
real, shown, work = sys.argv[1:]
front = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
front.bind(shown)
onward = {}
while True:
    for ready in select.select([front, *onward.values()], [], [])[0]:
        if ready is front:
            said, who = front.recvfrom(65536)
            if said == b"GET_CAPABILITY group_mgmt" and os.path.exists(work + "/cmac"):
                front.sendto(b"AES-128-CMAC", who)
                continue
            if who not in onward:
                onward[who] = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                onward[who].bind("%s/onward.%d" % (work, len(onward)))
                onward[who].connect(real)
            onward[who].send(said)
        else:
            for who, each in onward.items():
                if each is ready:
                    try:
                        front.sendto(each.recv(65536), who)
                    except OSError:
                        pass
PY
relay=$!
waited=0
while [ ! -e "$work/relay/lo" ]; do
	waited=$((waited + 1))
	[ "$waited" -gt 50 ] && { echo "wifi.sh: the relay never started" >&2; exit 1; }
	sleep 0.1
done

"$build/netcfgd" $daemon_flags --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
while [ ! -e "$work/run/fuzznet.sock" ]; do
	waited=$((waited + 1))
	if [ "$waited" -gt 50 ]; then
		cat "$work/daemon.log" >&2
		echo "wifi.sh: the daemon never bound its socket" >&2
		exit 1
	fi
	sleep 0.1
done

contains "status reaches the supplicant" "$("$ncfg" wifi status)" "lo "
contains "an empty scan says so" "$("$ncfg" wifi scan)" "no access points"

# The response types have to survive serde. An internally tagged enum cannot
# carry a bare sequence, and the failure is a daemon that answers nothing --
# so the JSON form is checked rather than assumed.
contains "a scan serialises" "$("$ncfg" wifi scan --json)" '"access_points"'

# **The join does not happen here, and this section does not need one.** Since
# 0197 `ncfg wifi connect` waits for `CTRL-EVENT-CONNECTED` rather than
# reporting `SELECT_NETWORK`'s OK, and this fake associates only when a test
# says so -- `JOIN <ssid>`, which is not a supplicant command and exists
# because an association needs an access point that is not here. So the command
# times out, and under `set -e` that aborted the script before any of the
# read-backs below ran: the whole section was lost to a setup step whose
# outcome it never cared about.
#
# What it wants is the network *loaded*, which is exactly what the checks below
# read back out of the running supplicant. So the status is allowed to be
# non-zero and **the reason is asserted rather than ignored** -- a connect that
# fails for any other cause still fails here, which `|| true` alone would have
# swallowed.
attempt=$("$ncfg" wifi connect HomeFiber 2>&1 || true)
contains "WPA3 is refused of a radio that cannot protect management frames" "$attempt" "no BIP-CMAC"
: > "$work/cmac"
attempt=$("$ncfg" wifi connect HomeFiber 2>&1 || true)
contains "connect loads the network, even where nothing joins" \
	"$attempt" "did not join within"
check "the SSID arrived intact" \
	"$("$cli" -p "$work/ctrl" -i lo get_network 0 ssid)" '"HomeFiber"'
# Read back out of a running supplicant rather than asserted against the
# renderer, which is what makes this worth having: it says the supplicant
# accepted both modes and kept them. `FT-SAE` is the offer of fast transition,
# and it is an offer rather than a demand -- an access point that does no
# 802.11r is simply not in the intersection.
check "WPA3 means SAE, and offers fast transition" \
	"$("$cli" -p "$work/ctrl" -i lo get_network 0 key_mgmt)" "SAE FT-SAE"
check "WPA3 means protected management frames" \
	"$("$cli" -p "$work/ctrl" -i lo get_network 0 ieee80211w)" "2"
# **The metric reaches the supplicant as a priority, inverted.** 0154 replaced
# `wifi { priority }` with a network-level `metric` that ranks the network
# against every link on the machine, and route metrics run the other way up --
# lower wins -- so `join_rank` hands the supplicant `4096 - metric`. Asserting
# the derived number rather than the one written is the point: it is the only
# check that the inversion happens exactly once.
check "the metric reaches the supplicant, inverted into a priority" \
	"$("$cli" -p "$work/ctrl" -i lo get_network 0 priority)" "3996"
# **`sae_password`, not `psk`, and the supplicant was right to refuse.** This
# network is WPA3 -- the two checks above assert SAE and protected management
# frames -- and 0205 gives SAE its own credential field, because a `psk` is
# capped at 63 characters and `sae_password` is not. So nothing had set a psk
# and `get_network 0 psk` answered FAIL, which is a real supplicant answering
# honestly about a field netcfgd deliberately does not use here. The star is
# all either field ever gives back: the value is write-only, which is why this
# can only ask whether one arrived and not what it was.
check "the passphrase resolved from the secrets directory" \
	"$("$cli" -p "$work/ctrl" -i lo get_network 0 sae_password)" "*"
# The radio's own address, since the device names no `mac` policy: the
# supplicant's default, -1, would defer to a global netcfgd does not set.
check "one pinned access point is the only one it may join" \
	"$("$cli" -p "$work/ctrl" -i lo get_network 0 bssid)" "02:00:00:00:00:09"
check "the permanent address is asked for" \
	"$("$cli" -p "$work/ctrl" -i lo get_network 0 mac_addr)" "0"

# Office goes in beside HomeFiber rather than over it, so it is found by its
# SSID and not assumed to be network 0.
attempt=$("$ncfg" wifi connect Office 2>&1 || true)
contains "connect loads a second network" "$attempt" "did not join within"
office=$("$cli" -p "$work/ctrl" -i lo list_networks | awk -F '\t' '$2 == "Office" { print $1 }')
office_get() { "$cli" -p "$work/ctrl" -i lo get_network "$office" "$1"; }
check "WPA2 offers PSK and fast transition" "$(office_get key_mgmt)" "WPA-PSK FT-PSK"
check "WPA2 is RSN, never WPA1" "$(office_get proto)" "RSN"
check "WPA2 offers protected management frames" "$(office_get ieee80211w)" "1"
check "WPA2's passphrase goes in as psk" "$(office_get psk)" "*"
check "a hidden network is scanned for by name" "$(office_get scan_ssid)" "1"
check "two access points are the ones it may join" "$(office_get bssid_accept)" \
	"02:00:00:00:00:01 02:00:00:00:00:02"
contains "roaming among them is a background scan" "$(office_get bgscan)" '"simple:'

attempt=$("$ncfg" wifi connect Corp 2>&1 || true)
contains "connect loads an EAP-TLS network" "$attempt" "did not join within"
corp=$("$cli" -p "$work/ctrl" -i lo list_networks | awk -F '\t' '$2 == "Corp" { print $1 }')
corp_get() { "$cli" -p "$work/ctrl" -i lo get_network "$corp" "$1"; }
check "the client certificate is named by its path" "$(corp_get client_cert)" "\"$work/certs/you.pem\""
check "and so is its key" "$(corp_get private_key)" "\"$work/certs/you.key\""

# The boundary, from the outside: `connect` joins what the config describes
# and cannot be talked into anything else.
#
# What it used to assert was that the refusal names the *admin tier*, which is
# where adding a network lived until 0124 moved it to `wifi`. The message was
# corrected with that decision and this was not, because live scripts are not
# in `make check` -- so the suite that would have caught it is the one nobody
# runs before committing. It is the same boundary either way; what changed is
# that naming a network nobody configured is now a missing name rather than a
# permission you do not hold, and the refusal has to point at the verb that
# fixes it.
unknown=$("$ncfg" wifi connect Neighbour 2>&1 || true)
contains "an unconfigured network is refused" "$unknown" "no \`network\` block"
contains "and the refusal names the verb that adds one" "$unknown" "ncfg wifi add"
contains "and lists what is available" "$unknown" "Cafe, Corp, HomeFiber, Office"

contains "disconnect works" "$("$ncfg" wifi disconnect)" "disconnected"

# Decision 0014: iwd is refused by name rather than served by wpa_supplicant.
sed 's/backend     = "wpa_supplicant"/backend     = "iwd"/' "$work/etc/netcfgd.conf" \
	> "$work/etc/netcfgd.conf.new"
mv "$work/etc/netcfgd.conf.new" "$work/etc/netcfgd.conf"
# The daemon watches the directory; give it a moment to notice.
sleep 1
contains "iwd is refused by name" "$("$ncfg" wifi scan 2>&1 || true)" "iwd backend"

# A daemon that could not serialise an answer says so rather than dropping the
# connection in silence. Nothing above should have triggered it.
if grep -q "could not serialise" "$work/daemon.log"; then
	echo "FAIL the daemon failed to serialise a response"
	cat "$work/daemon.log"
	failures=$((failures + 1))
fi

echo
if [ "$failures" -eq 0 ]; then
	echo "wifi.sh: all checks passed"
else
	echo "wifi.sh: $failures failed"
	exit 1
fi
