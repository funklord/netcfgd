#!/bin/sh
# profile.sh -- the profile verbs, against a daemon that is actually running.
#
# WHAT THIS IS FOR
#   The gui's tray lists profiles and switches between them, and it does that
#   over the socket rather than off its own disk -- so what the tray can do is
#   exactly what `profile_list` and `profile_set` do. Neither had ever been
#   spoken to a running daemon. The unit tests drive the loader and the cli
#   with no socket in sight, which is the half that was already covered.
#
# WHAT IT CHECKS, AND WHY EACH ONE
#   That a shipped profile and an operator's own are both listed, and reported
#   as whose they are -- the tray labels them differently and a wrong flag
#   sends somebody to edit a file the next upgrade replaces.
#
#   That switching takes effect *in the document*, not merely in the file: the
#   daemon answers `chosen` from what the loader compiled, so a selection that
#   did not survive the load must not be announced as in force.
#
#   That a name with no directory is refused, and that the refusal says what
#   there is. This is the check that cannot live in the client: only the
#   machine netcfgd runs on knows which directories exist, and a gui checking
#   its own disk would be answering about the wrong host.
#
#   That unsetting goes back to no profile chosen rather than to a profile
#   called "none" -- the distinction 0151 exists to keep, checked where it is
#   easiest to lose.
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

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "profile.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "profile.sh: skipping: $1"
	exit 0
}

[ -x "$build/netcfgd" ] || skip "netcfgd is not built"

# Short, because a unix socket path is capped at about 108 bytes and the
# daemon binds one inside the run directory.
work=$(mktemp -d /tmp/ncfg-prof.XXXXXX)
ncfg="$build/ncfg"
[ -x "$ncfg" ] || ncfg="$build/netcfgd"
daemon=
failures=0

cleanup() {
	[ -n "$daemon" ] && kill "$daemon" 2>/dev/null || true
	wait "$daemon" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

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
# The other direction, for the one assertion here that needs it: a station list
# written under the wrong key is not a missing line but a present and wrong one,
# and `contains` cannot say that. Reaching it needs the renderer and the parser
# to be wrong together, which no single sabotage produces -- see the note beside
# the `access_point` block for what that means about its weight.
missing() {
	case "$2" in
	*"$3"*)
		echo "FAIL $1"
		echo "       expected NOT to contain: $3"
		echo "       actual:                  $2"
		failures=$((failures + 1))
		;;
	*) echo "ok   $1" ;;
	esac
}

mkdir -p "$work/etc/conf.d" "$work/etc/profile/office" "$work/run" \
	"$work/factory/profile/offline"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR="$work/run"
export NCFG_FACTORY_DIR="$work/factory"

# **The admin tier, opened deliberately.** Switching a profile is a
# configuration write, so the daemon refuses it to anything but root by
# default -- which is correct, and which this test found by being refused.
# Opening it here is what lets the test run as whoever is building; the tier
# itself is checked by `acl.sh`, not by this.
cat > "$work/etc/netcfgd.conf" <<'CONF'
global {
	control {
		root   = "any"
	}
}
device lo {
	mtu = 1500
}
interface lo {
	config = "null"
}
# A radio, with no `interface` block because nothing here is to be configured
# by it -- the document is what this test is about. It is here because a wifi
# policy was on the renderer's unrenderable list, so `ncfg profile save` was
# refused outright on any machine with an activated radio, which is every
# machine netcfgd writes `device <iface> { wifi { autoconnect = true } }` into.
# Its presence makes the assertions below test that path: the daemon proves a
# snapshot reproduces the running document before keeping it, so a key this
# renderer got wrong would refuse the save rather than lose the key quietly.
device wlan-test {
	wifi {
		autoconnect = false
		regdom = "SE"
		powersave = "off"
	}
}
# A routing rule, for the same reason the radio above is here: one rule used to
# put `N routing rule(s)` on the renderer's unrenderable list and refuse the
# whole save, so policy routing and profiles were mutually exclusive -- and
# policy routing is how a second uplink or a one-subnet VPN is written, which is
# to say by the machines most likely to want more than one profile. It also
# exercises the `override` set: a rule the base defines and the snapshot
# restates is a redefinition without it, which is the trap the bluetooth comment
# in `write_profile_snapshot` records.
rule "profile-probe" {
	priority = 1200
	from = "192.0.2.0/24"
	lookup = 99
}
# An access point, third on the same list and for the same reason -- and the
# one whose absence was hardest to work around, because a machine serving a
# hotspot is a machine whose configuration changes with where it is, which is
# what profiles are for. Nothing here starts hostapd: an `access_point` block
# plans work only alongside an `interface` block for the same radio, and the
# subject is the document.
#
# **What the station list is here for, measured rather than assumed.** Both
# sabotages written against it -- dropping `access_point` from the override set,
# and writing a deny list under `allow` -- turn this script red, and *neither
# one reaches the assertion written for it*. Both fail three checks earlier, at
# `profile save` itself, because the daemon proves a snapshot reproduces the
# running document before keeping it and a snapshot that does not is refused: so
# the file the later checks read does not exist to be read.
#
# That is the same thing the comment above the assertions says and is worth
# naming here too, because it decides what these lines are worth. They are not
# the guard against a renderer fault -- the round-trip proof is, and it fires
# first. They are what says *which* block was at fault when a save is refused,
# and they are the guard against the one shape the proof cannot see: a renderer
# and a parser wrong in mirroring directions, where the document compares equal
# and the file on disk says something else.
access_point "profile-ap" {
	device = "wlan-test"
	channel = 36
	band = "5"
	wifi {
		psk = "@secret:profile-ap"
	}
	access_control {
		deny = ["aa:bb:cc:dd:ee:ff"]
	}
}
CONF

# The operator's own profile, and the shipped one beside it. `mtu` because it
# is observable in the compiled document without touching the machine -- and
# on the `device`, not the `interface`, since 0155's restructure moved what is
# true of hardware whether or not anything is connected.
cat > "$work/etc/profile/office/10-office.conf" <<'CONF'
override device lo {
	mtu = 9000
}
CONF
cat > "$work/factory/profile/offline/10-offline.conf" <<'CONF'
global {
	networking = "off"
}
CONF

"$build/netcfgd" $daemon_flags --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
while [ ! -e "$work/run/fuzznet.sock" ]; do
	waited=$((waited + 1))
	if [ "$waited" -gt 50 ]; then
		echo "profile.sh: the daemon never bound its socket; log:" >&2
		cat "$work/daemon.log" >&2
		exit 1
	fi
	sleep 0.1
done

# --- listing, through the socket rather than off this disk

listed=$("$ncfg" profile list 2>&1)
contains "the operator's profile is listed as theirs" "$listed" "office  (yours)"
contains "the shipped one is listed as shipped" "$listed" "offline  (shipped)"
check "nothing is chosen to begin with" "$("$ncfg" profile get 2>&1)" "no profile chosen"

# --- switching

"$ncfg" profile set office > "$work/set.log" 2>&1 ||
	{ echo "FAIL could not set"; cat "$work/set.log"; failures=$((failures + 1)); }
check "the daemon reports the profile it compiled" "$("$ncfg" profile get 2>&1)" "office"

# The profile's own drop-in is in force, which is the thing a selection is
# *for*. Reported from the document, so this fails if the profile directory
# was selected but never read.
mtu=$("$ncfg" show 2>/dev/null |
	python3 -c 'import sys,json; print(json.load(sys.stdin)["devices"][0].get("mtu"))' 2>/dev/null ||
	echo "unreadable")
check "the chosen profile's drop-in is in force" "$mtu" "9000"

listed=$("$ncfg" profile list 2>&1)
contains "the chosen one is marked" "$listed" "* office"

# --- a name with no directory

# The cli refuses this before the socket, from the list the daemon gave it, so
# what is checked here is that the two agree about what exists. The daemon
# refuses the same request identically for a client that does not pre-check --
# which is the case the gui is, and is why the check lives there too.
refused=$("$ncfg" profile set nosuch 2>&1 || true)
contains "a name with no directory is refused" "$refused" "no profile called \`nosuch\`"
contains "and the refusal says what there is" "$refused" "office"
check "and the machine is still on the profile it had" "$("$ncfg" profile get 2>&1)" "office"

# --- the shipped profile, which is the one a package can offer

"$ncfg" profile set offline > "$work/off.log" 2>&1 ||
	{ echo "FAIL could not select the shipped profile"; failures=$((failures + 1)); }
off=$("$ncfg" show 2>/dev/null |
	python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["globals"]["networking"], d["interfaces"][0]["enabled"])' 2>/dev/null ||
	echo "unreadable")
check "the shipped profile turns networking off and downs the link" "$off" "off False"

# --- saving, which is the verb that never reached the daemon

# **`ncfg profile save` wrote locally whatever was listening**, alone among
# the write verbs: every other one takes the socket first and the directory
# only when nothing answers (0127), because `/etc/netcfgd` is root's and a
# client is not. `Request::ProfileSave` existed, the daemon served it, the
# authorizer placed it at the `admin` tier -- and nothing sent it. An
# unprivileged operator with netcfgd running got "could not create
# /etc/netcfgd/profile/<name>: Permission denied" for a request that would
# have worked.
#
# This file is where that should have been caught: it exists because the
# profile verbs "had never been spoken to a running daemon", and it went on
# not speaking this one.
#
# **The wording is the discriminator, and it is the only one there is.** Both
# paths write the same files, so the disk cannot say which ran. Only the
# socket branch prints netcfgd as the actor; the local branch prints `wrote
# <path>`, which is 0127's rule about not handing a path back showing through
# as an observable difference.
saved=$("$ncfg" profile save weekend 2>&1 || true)
contains "saving asks the daemon rather than writing the file itself" \
	"$saved" "netcfgd saved"
check "and the machine is running what was saved" \
	"$("$ncfg" profile get 2>&1)" "weekend"
check "the snapshot is where netcfgd files them" \
	"$([ -f "$work/etc/profile/weekend/00-saved.conf" ] && echo yes || echo no)" "yes"
# The radio's own block, and a key inside it. The save succeeding at all is
# most of the evidence -- the daemon's proof would have refused it otherwise --
# but a block written empty would pass that proof only by accident, so the
# non-default key is named.
snapshot=$(cat "$work/etc/profile/weekend/00-saved.conf")
contains "a radio's policy is in the snapshot" "$snapshot" "wifi {"
contains "and the keys inside it, not just the block" "$snapshot" "autoconnect = false"
contains "including one the parser normalises" "$snapshot" "regdom = \"SE\""
# The rule, and as an override: the base defines it, so restating it plainly
# would be a redefinition the loader refuses. The save succeeding at all is most
# of the evidence, since the daemon proves a snapshot reproduces the running
# document before keeping it.
contains "a routing rule is in the snapshot" "$snapshot" "rule \"profile-probe\""
contains "marked override, because the base defines it" "$snapshot" "override rule"
contains "and carries the selector it was given" "$snapshot" "from = \"192.0.2.0/24\""
# The access point, likewise as an override, and its station list by the key it
# is under rather than by the addresses in it: `deny` and `allow` are one list
# in the model and the key is the whole of the policy.
contains "an access point is in the snapshot" "$snapshot" "access_point \"profile-ap\""
contains "marked override, because the base defines it" "$snapshot" "override access_point"
contains "its credential stays a reference" "$snapshot" "psk = \"@secret:profile-ap\""
contains "and the station list keeps the policy it was given" "$snapshot" "deny = ["
missing "which is not silently the other one" "$snapshot" "allow = ["
# The refusal is the daemon's too, and it must arrive as a sentence rather
# than as a client-side guess about a directory it cannot see.
again=$("$ncfg" profile save weekend 2>&1 || true)
contains "saving over one that exists is refused" "$again" "already exists"

# --- deleting (10.801), through the daemon like every verb here

# `weekend` is the one in use, having just been saved and selected.
inuse=$("$ncfg" profile delete weekend 2>&1 || true)
contains "the profile in use is not deleted" "$inuse" "is the profile in use"
check "  and is still there" \
	"$([ -d "$work/etc/profile/weekend" ] && echo yes || echo no)" "yes"
shipped=$("$ncfg" profile delete offline 2>&1 || true)
contains "nor the one that came with the machine" "$shipped" "came with this machine"
byhand=$("$ncfg" profile delete office 2>&1 || true)
contains "nor one written by hand" "$byhand" "written by hand"
check "  whose file is left alone" \
	"$([ -f "$work/etc/profile/office/10-office.conf" ] && echo yes || echo no)" "yes"

# --- unsetting

"$ncfg" profile unset > "$work/unset.log" 2>&1 ||
	{ echo "FAIL could not unset"; failures=$((failures + 1)); }
# **Not a profile called "none".** The word matters: an absent selection means
# the machine runs its own configuration, and 0151 exists because the two were
# conflated when the feature was described.
check "unsetting goes back to none chosen" "$("$ncfg" profile get 2>&1)" "no profile chosen"
mtu=$("$ncfg" show 2>/dev/null |
	python3 -c 'import sys,json; print(json.load(sys.stdin)["devices"][0].get("mtu"))' 2>/dev/null ||
	echo "unreadable")
check "and the machine's own configuration is back" "$mtu" "1500"

"$ncfg" profile delete weekend > "$work/delete.log" 2>&1 ||
	{ echo "FAIL could not delete weekend"; cat "$work/delete.log"; failures=$((failures + 1)); }
check "a saved profile no longer in use is deleted" \
	"$([ -d "$work/etc/profile/weekend" ] && echo there || echo gone)" "gone"
missing "and is no longer listed" "$("$ncfg" profile list 2>&1)" "weekend"
typo=$("$ncfg" profile delete weekend 2>&1 || true)
contains "deleting it again says there is none, rather than succeeding" "$typo" \
	"no profile called"

if [ "$failures" -eq 0 ]; then
	echo
	echo "profile.sh: all checks passed"
else
	echo
	echo "profile.sh: $failures check(s) failed"
fi
exit "$failures"
