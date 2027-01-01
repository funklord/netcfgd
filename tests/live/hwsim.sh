#!/bin/sh
# Association, against simulated radios.
#
# The one thing wifi.sh cannot cover. It drives a real wpa_supplicant but has
# no radio, so everything up to "and then it joins the network" is verified and
# the joining is not. This loads mac80211_hwsim, stands up an access point on
# one virtual radio, and has netcfgd associate with it from the other.
#
#     sudo sh tests/live/hwsim.sh
#
# Needs real root: loading a module, creating a network namespace, and moving a
# wireless phy between namespaces are all things a user namespace cannot do.
#
# ## What it does to the machine, and what it undoes
#
# It loads `mac80211_hwsim`, which creates virtual radios. It does not touch
# any real wireless device: `mac80211` and `cfg80211` are already loaded by
# whatever driver your card uses, so nothing that card depends on is reloaded.
#
# Both virtual radios are moved into a private network namespace immediately,
# before anything else can notice them. That is not tidiness -- NetworkManager
# will happily adopt a new wireless device, start scanning on it, and point its
# own supplicant at the interface this test is trying to use. In a namespace it
# cannot see them.
#
# On exit -- including on failure or interrupt -- the namespace is deleted and
# the module is unloaded, but *only* if this script loaded it. A machine that
# already had `mac80211_hwsim` loaded is one where somebody else is using it,
# and this refuses to run rather than removing it out from under them.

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
ns=ncfg-hwsim
loaded_here=
created_ns=

find_in_sbin() {
	for dir in /usr/sbin /sbin /usr/local/sbin /usr/bin /bin; do
		if [ -x "$dir/$1" ]; then
			echo "$dir/$1"
			return 0
		fi
	done
	return 1
}

die() {
	echo "hwsim.sh: $1" >&2
	exit 1
}

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "hwsim.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "hwsim.sh: skipping: $1"
	exit 0
}

# ---------------------------------------------------------------- preflight

[ "$(id -u)" = 0 ] || skip "needs real root (module loading and phy netns moves)"

supplicant=$(find_in_sbin wpa_supplicant) || skip "wpa_supplicant is not installed"
iw=$(find_in_sbin iw) || skip "iw is not installed (apt install iw | apk add iw)"
ip=$(find_in_sbin ip) || die "no ip(8), which is not something this can work around"
[ -x "$build/ncfg" ] || skip "netcfgd is not built (make)"

# The AP side is wpa_supplicant in AP mode rather than hostapd, so this needs
# no package the station side did not already need. That requires the binary to
# have been built with CONFIG_AP=y, which Debian's is.
#
# There is deliberately no preflight check for it. The first version of this
# script grepped the binary for `AP-ENABLED`, anchored -- and the string in the
# binary is `AP-ENABLED ` with a trailing space, so the check reported "no AP
# mode" on a build that has it and skipped the entire test. A check that can
# only produce a false negative, on the one machine it was written for, is
# worse than no check: it turns a test that would have run into a test that
# reports "skipped" and looks fine.
#
# If AP mode really is missing, the access point below fails to start and the
# diagnostic there says so, having read what wpa_supplicant actually printed
# rather than guessing from the binary.

# A radio that cannot exist here is a missing tool, and the Makefile says so in
# as many words: a machine that cannot run this should get a skip rather than a
# failure. It did not get one. `make live` as root inside a container aborted
# the whole suite at `modprobe: not found` -- which is the one way this suite is
# meant to be run in full, since three of its scripts need real root.
#
# The line is drawn where the answer stops being about this machine: no kmod and
# no module in this kernel are both "not here", while a module that exists and
# will not load is worth going red over, and the `die` below still does that.
#
# Found through `find_in_sbin` like everything else, and that is not a detail.
# The first version asked `command -v`, which is a question about `$PATH` rather
# than about the machine: this repository's own desktop has no `/usr/sbin` in a
# user's `$PATH` and has the module, so `modinfo` reported "not here" about a
# kernel that has it. A preflight that can only produce a false negative turns a
# test that would have run into a skip that reads as a pass -- the mistake the
# `AP-ENABLED` grep above already made once, in this file.
modprobe=$(find_in_sbin modprobe) || skip "no modprobe (apt install kmod | apk add kmod)"
modinfo=$(find_in_sbin modinfo) || skip "no modinfo (apt install kmod | apk add kmod)"
rmmod=$(find_in_sbin rmmod) || skip "no rmmod (apt install kmod | apk add kmod)"
"$modinfo" mac80211_hwsim >/dev/null 2>&1 ||
	skip "this kernel has no mac80211_hwsim module"

if grep -q '^mac80211_hwsim ' /proc/modules; then
	die "mac80211_hwsim is already loaded, so something else is using it.
       This will not unload a module it did not load. Run
       \`rmmod mac80211_hwsim\` yourself first if it is safe to."
fi

# ------------------------------------------------------------------ cleanup

cleanup() {
	status=$?
	set +e
	# Two ways of naming what to kill, because one of them was not enough.
	#
	# `ip netns pids` finds what is *in* the namespace -- netcfgd and both
	# supplicants. What it cannot see is the subshell the background job
	# forked, which stays in the initial namespace and holds this script's
	# stdout; a run that leaves it behind leaves a reader of that pipe waiting
	# for an end-of-file that never comes, which is a suite that hangs rather
	# than fails. One run here did exactly that: the script itself had exited,
	# the namespace and the work directory were gone, and netcfgd, two
	# supplicants and that subshell were still up ten minutes later. The
	# enumeration is right when it works and is not something to rely on alone.
	#
	# And then wait, because a SIGTERM is not an exit. netcfgd writes its run
	# directory on the way out, so the `rm -rf` below was racing a daemon still
	# shutting down -- it emptied the directory, the daemon put something back,
	# and the rmdir failed with "Directory not empty".
	[ -n "${daemon_job:-}" ] && kill "$daemon_job" 2>/dev/null
	if [ -n "$created_ns" ]; then
		"$ip" netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
		for _ in 1 2 3 4 5 6 7 8 9 10; do
			[ -z "$("$ip" netns pids "$ns" 2>/dev/null)" ] && break
			sleep 0.2
		done
		# Whatever is left has had two seconds to take a hint. A supplicant
		# whose radio is about to be removed from under it is the plausible
		# candidate, and there is nothing to be gained by waiting longer.
		"$ip" netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
		"$ip" netns delete "$ns" 2>/dev/null
	fi
	# Reap the background job, so nothing of this script's outlives it.
	[ -n "${daemon_job:-}" ] && { kill -9 "$daemon_job" 2>/dev/null; wait "$daemon_job" 2>/dev/null; }
	# The phys go back to the initial namespace when the namespace is deleted,
	# and then away entirely with the module. Unloading is what keeps this from
	# leaving two wireless devices for the desktop to find.
	if [ -n "$loaded_here" ]; then
		# The module can take a moment to become removable after its
		# interfaces go away.
		for _ in 1 2 3 4 5; do
			"$rmmod" mac80211_hwsim 2>/dev/null && break
			sleep 0.4
		done
		if grep -q '^mac80211_hwsim ' /proc/modules; then
			echo "hwsim.sh: could not unload mac80211_hwsim; \`rmmod mac80211_hwsim\`" >&2
		fi
	fi
	# Retried, because the wait above is a claim about processes and this is a
	# claim about a directory. `rm -rf` walks, unlinks and then rmdirs, so
	# anything writing between the walk and the rmdir defeats it once; a
	# second attempt after the writer is certainly gone does not need to know
	# which writer it was. Seen twice, unreproduced afterwards -- the run that
	# left its work directory behind still exited 0, so it was litter on
	# whichever machine has root rather than a failing test.
	if [ -n "${work:-}" ]; then
		for _ in 1 2 3; do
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
	fi 2>/dev/null
			[ -d "$work" ] || break
			sleep 0.5
		done
		[ -d "$work" ] && echo "hwsim.sh: left $work behind" >&2
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

# -------------------------------------------------------------- the radios

before=$(ls /sys/class/ieee80211 2>/dev/null | sort)
# Three radios, not two: the third is a second access point, so that choosing
# between saved networks can be tested rather than reasoned about. It costs one
# more simulated phy and nothing else -- hwsim radios are free and hear each
# other by default, which is exactly the topology "two networks in range" needs.
"$modprobe" mac80211_hwsim radios=3 || die "could not load mac80211_hwsim"
loaded_here=yes
# udev renames interfaces asynchronously; give it a moment before reading them.
sleep 1
after=$(ls /sys/class/ieee80211 | sort)

# **Empty lines are stripped, and a machine with no radio at all is why.** The
# set difference was `echo "$before\n$after" | sort | uniq -u`, and where
# `before` is empty -- a machine with no wireless device whatsoever, which is
# every guest in the VM tier -- the concatenation carries a blank line that
# `uniq -u` keeps as a unique entry. So three new phys counted as four and this
# died with `expected 3 new phys, got:  phy0 phy1 phy2`, the double space after
# the colon being the empty one. It could not fire on a machine with a real
# radio, because there the baseline is never empty.
#
# Counted with `grep -c .` rather than `wc -l` for the same reason: `wc -l` on
# an empty `$phys` reports 1, so "no new phys at all" would be one line away
# from reading as one.
phys=$(printf '%s\n%s\n' "$before" "$after" | grep -v '^$' | sort | uniq -u)
[ "$(printf '%s\n' "$phys" | grep -c .)" = 3 ] ||
	die "expected 3 new phys, got: $(printf '%s' "$phys" | tr '\n' ' ')"

ap_phy=$(echo "$phys" | sed -n 1p)
ap2_phy=$(echo "$phys" | sed -n 2p)
sta_phy=$(echo "$phys" | sed -n 3p)

netdev_of() {
	ls "/sys/class/ieee80211/$1/device/net" 2>/dev/null | head -1
}
ap_dev=$(netdev_of "$ap_phy")
ap2_dev=$(netdev_of "$ap2_phy")
sta_dev=$(netdev_of "$sta_phy")
[ -n "$ap_dev" ] && [ -n "$sta_dev" ] && [ -n "$ap2_dev" ] ||
	die "the new phys have no interfaces"

echo "hwsim.sh: ap $ap_phy/$ap_dev, ap2 $ap2_phy/$ap2_dev, station $sta_phy/$sta_dev"

"$ip" netns add "$ns" || die "could not create the network namespace"
created_ns=yes
# Into the namespace before anything else can adopt them.
"$iw" phy "$ap_phy" set netns name "$ns" || die "could not move $ap_phy"
"$iw" phy "$ap2_phy" set netns name "$ns" || die "could not move $ap2_phy"
"$iw" phy "$sta_phy" set netns name "$ns" || die "could not move $sta_phy"
"$ip" -n "$ns" link set lo up

inns() { "$ip" netns exec "$ns" "$@"; }

# ------------------------------------------------------------------ fixtures

# Short, because a unix socket path has to fit in SUN_LEN.
work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-hwsim.XXXXXX")
mkdir -p "$work/etc/secrets" "$work/run" "$work/ctrl" "$work/ap" "$work/ap2"

passphrase=hunter2hunter2

# The access point. wpa_supplicant in AP mode: `mode=2` with an explicit
# frequency, since there is no scan to learn one from.
#
# Channel 1 (2412 MHz) because AP mode needs permission to transmit, and the
# world-roaming regulatory domain a fresh hwsim radio inherits allows it there:
# the 2402-2472 range carries no NO-IR flag. Pick a channel that does and the
# radio comes up and never beacons, which looks like an association failure
# several steps later.
#
# Nothing here changes the regulatory domain, and it would not matter to a real
# card if it did -- modern wifi hardware registers as self-managed and ignores
# the global setting.
cat > "$work/ap/ap.conf" <<CONF
ctrl_interface=$work/ap/ctrl
update_config=0

network={
	ssid="netcfgd-test"
	mode=2
	frequency=2412
	key_mgmt=SAE WPA-PSK
	proto=RSN
	ieee80211w=1
	psk="$passphrase"
}
CONF

# Where the `roam` hook writes. Every document below carries the hook, so the
# count is meaningful from the moment the daemon starts: a roam that fires when
# nothing moved would show up as a line here, and one that should have fired and
# did not shows up as its absence.
roamlog=$work/roams
: > "$roamlog"

cat > "$work/etc/netcfgd.conf" <<CONF
device $sta_dev {
	wifi { backend = "wpa_supplicant"; autoconnect = true }
}

network "netcfgd-test" {
	wifi   { psk = "@secret:test"; proto = "wpa2+wpa3" }
	config = "null"
}

interface $sta_dev {
	config = "null"
	on roam {
	echo "roam bssid=\$NCFG_BSSID" >> $roamlog
	}
}
CONF
printf '%s' "$passphrase" > "$work/etc/secrets/test"
chmod 600 "$work/etc/secrets/test"

ncfg="$build/ncfg"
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

# ------------------------------------------------------------- the access point

inns "$supplicant" -B -Dnl80211 -i "$ap_dev" -c "$work/ap/ap.conf" \
	> "$work/ap/log" 2>&1 || die "could not start the access point"

# Polled through the control socket rather than by watching the log: with `-B`
# the interesting output happens after the fork, where the redirect no longer
# reaches. In AP mode `wpa_state` reaches COMPLETED once the BSS is up.
waited=0
ap_state=
until [ "$ap_state" = COMPLETED ]; do
	ap_state=$(inns "$cli" -p "$work/ap/ctrl" -i "$ap_dev" status 2>/dev/null |
		sed -n 's/^wpa_state=//p')
	waited=$((waited + 1))
	if [ "$waited" -gt 150 ]; then
		echo "hwsim.sh: the access point never came up (last state: ${ap_state:-none})" >&2
		if grep -q 'not included in the build' "$work/ap/log"; then
			echo "hwsim.sh: this wpa_supplicant was built without CONFIG_AP." >&2
			echo "hwsim.sh:   install hostapd and use it as the AP instead." >&2
		fi
		cat "$work/ap/log" >&2
		exit 1
	fi
	sleep 0.1
done
echo "ok   the access point is beaconing"

# ------------------------------------------------------------------- netcfgd

# `ncfg wifi *` goes over the control socket, so the daemon has to be running
# inside the namespace -- exporting these here would only affect this shell.
# **Every invocation gets the tmpfs, not just the daemon's.**
#
# `ip netns exec` unshares a *fresh mount namespace per invocation*, and
# `ncfg apply` went through the daemon only when `--confirm` was given --
# without it the CLI applied in its own process, so dhcpcd was the CLI's child
# rather than the daemon's. (Every apply goes to a running daemon since
# 7e13290e; the tmpfs still goes to every invocation, which costs nothing and
# covers a CLI run with no daemon.) Containing only the daemon therefore
# contained nothing:
# measured, the daemon sat in mnt:[4026536358] holding the tmpfs while dhcpcd
# ran in mnt:[4026536361] and wrote its lease to the operator's real
# /var/lib/dhcpcd.
#
# netcfgd cannot redirect it. dhcpcd 10.1.0 has no --dbdir and its state
# directory is compiled in, so the only lever is the mount namespace and this
# is the only place to pull it.
innc() {
	# **`NCFG_DHCPCD_HOOK` as well, and its absence is why the address half
	# could not pass in an uninstalled tree.** Since 0178 netcfgd refuses to
	# start dhcpcd when its shipped hook is missing, because a lease's
	# nameservers would then never reach netcfgd and the resolver would be
	# written empty -- so in a tree that has not been installed, with no
	# udhcpc or busybox either, it correctly offers no client at all:
	#
	#     no DHCPv4 client could be started for wlan2: udhcpc and busybox are
	#     not installed, and the dhcpcd hook is not installed at
	#     /usr/libexec/netcfgd/dhcpcd-hook
	#
	# That is netcfgd being right and this script being silent about where the
	# hook is. `hooks.sh`, `dhcpcd.sh`, `exec_refused.sh` and
	# `switch_network.sh` all point at the in-tree copy; this one drives dhcp
	# in 37 places and did not, and nothing noticed because the whole script
	# skips on a machine without real root -- so its address half had never
	# run anywhere until the VM tier ran it.
	inns env NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run" \
		NCFG_WPA_CTRL_DIR="$work/ctrl" \
		NCFG_DHCPCD_HOOK="$repo/packaging/hooks/dhcpcd-hook" sh -c '
		if [ -d /var/lib/dhcpcd ]; then
			mount -t tmpfs tmpfs /var/lib/dhcpcd || exit 90
			# A fresh tmpfs is empty. Anything visible is the host
			# showing through, and mount(8) returning 0 is not
			# evidence that the view changed.
			if [ -n "$(ls -A /var/lib/dhcpcd 2>/dev/null)" ]; then
				echo "the tmpfs over /var/lib/dhcpcd did not take" >&2
				exit 91
			fi
		fi
		exec "$@"
	' sh "$@"
}

# Taken before anything starts, so the containment above can be checked rather
# than asserted. A tmpfs that silently failed to mount looks exactly like one
# that worked, right up until the lease lands in the operator's directory.
host_leases_before=$(ls /var/lib/dhcpcd 2>/dev/null | sort)

# **A tmpfs over dhcpcd's lease directory, in the namespace netcfgd's children
# inherit.** netcfgd gives dhcpcd `-c`, `-f`, `-b`, `-m` and the interface and
# no lease-directory override, so dhcpcd uses its compiled-in /var/lib/dhcpcd
# -- which, without this, is the *host's*. `ip netns exec` unshares a mount
# namespace per invocation, so the mount has to happen in the same one that
# execs the daemon, and every dhcpcd netcfgd spawns then inherits it.
#
# This is the failure `dhcpcd_orphan.sh` was fixed for on the same day, in its
# quieter form: not killing the operator's processes, only writing into their
# state. A test that leaves a lease file named after a simulated radio in a
# real /var/lib/dhcpcd has reached outside its sandbox either way.
innc "$build/netcfgd" $daemon_flags --no-apply-on-start > "$work/daemon.log" 2>&1 &
# Kept so cleanup can kill this by name rather than only by namespace. `$!` is
# the *subshell* the background function call forked, not netcfgd, and that is
# the point: it is the process holding this script's stdout open, and it sits
# in the initial namespace where `ip netns pids` never looks.
daemon_job=$!
waited=0
while [ ! -e "$work/run/fuzznet.sock" ]; do
	waited=$((waited + 1))
	if [ "$waited" -gt 100 ]; then
		cat "$work/daemon.log" >&2
		# Exit 90 is the wrapper above failing to mount a tmpfs over
		# dhcpcd's lease directory. It refuses rather than running
		# uncontained, so say which of the two happened.
		case "$(cat "$work/daemon.log" 2>/dev/null)" in
		*"did not take"* | *"Operation not permitted"*)
			die "could not contain /var/lib/dhcpcd, so the daemon was \
not started rather than have dhcpcd write to the host's"
			;;
		esac
		die "the daemon never bound its socket"
	fi
	sleep 0.1
done

plan=$(innc "$ncfg" plan)
contains "the plan starts a supplicant for the radio" "$plan" "backend.start $sta_dev"

innc "$ncfg" apply > "$work/apply.log" 2>&1 || {
	echo "FAIL apply did not succeed"
	cat "$work/apply.log"
	exit 1
}
echo "ok   netcfgd started a supplicant and gave it the network"

# ---------------------------------------------------------------- association
#
# The whole point of the file. Everything above this line was already covered
# without a radio.

waited=0
state=
until [ "$state" = COMPLETED ]; do
	state=$(inns "$cli" -p "$work/ctrl" -i "$sta_dev" status 2>/dev/null |
		sed -n 's/^wpa_state=//p')
	waited=$((waited + 1))
	if [ "$waited" -gt 200 ]; then
		echo "FAIL never associated (last state: ${state:-none})"
		inns "$cli" -p "$work/ctrl" -i "$sta_dev" status 2>&1 | head -20
		failures=$((failures + 1))
		break
	fi
	sleep 0.1
done
[ "$state" = COMPLETED ] && echo "ok   associated"

if [ "$state" = COMPLETED ]; then
	status=$(inns "$cli" -p "$work/ctrl" -i "$sta_dev" status)
	ssid=$(printf '%s\n' "$status" | sed -n 's/^ssid=//p')
	check "on the network the document named" "$ssid" "netcfgd-test"

	# Transitional mode has to actually negotiate one of the two, and which
	# one is the thing no fixture could ever tell us.
	keymgmt=$(printf '%s\n' "$status" | sed -n 's/^key_mgmt=//p')
	# `FT-*` is a success rather than a surprise: netcfgd offers fast
	# transition beside each base mode now, so an access point that does
	# 802.11r may select it, and that is the outcome the offer is for.
	case "$keymgmt" in
	SAE | WPA2-PSK* | WPA-PSK* | FT-SAE* | FT-PSK*)
		echo "ok   negotiated $keymgmt from the transitional offer"
		;;
	*)
		echo "FAIL unexpected key management: $keymgmt"
		failures=$((failures + 1))
		;;
	esac

	# **A password that is wrong, said so, and the right one taken at once**
	# (10.1201): first as WPA3 has it, whose access point answers with a status,
	# and then as WPA2 has it, where the supplicant works it out. The stored
	# password is changed and the network joined in the next breath, as `ncfg
	# wifi password` and a desktop's prompt do, so a join that used what the
	# supplicant had from before shows here. Off the network first: on it, a join
	# has nothing to do and tries no password.
	join_with() { # PASSWORD
		innc "$ncfg" wifi disconnect "$sta_dev" > /dev/null 2>&1 || true
		printf '%s' "$1" > "$work/etc/secrets/test"
		innc "$ncfg" wifi connect netcfgd-test "$sta_dev" 2>&1 || true
	}
	for generation in "$keymgmt" wpa2; do
		if [ "$generation" = wpa2 ]; then
			sed -i 's/proto = "wpa2+wpa3"/proto = "wpa2"/' "$work/etc/netcfgd.conf"
			waited=0
			until innc "$ncfg" show 2>/dev/null | tr -d ' \n' | grep -q '"wpa2"' ||
				[ "$waited" -gt 50 ]; do
				waited=$((waited + 1))
				sleep 0.2
			done
		fi
		said=$(join_with "not the password")
		contains "$generation: a wrong password is said to be" "$said" \
			"the password is not this network's"
		contains "$generation:   with the command that stores another" "$said" \
			'ncfg wifi password "netcfgd-test"'
		said=$(join_with "$passphrase")
		check "$generation: and the right one joins at once" \
			"$(inns "$cli" -p "$work/ctrl" -i "$sta_dev" status | sed -n 's/^wpa_state=//p')" \
			"COMPLETED"
		# Its own sentence, as the radio may be joined by something else since.
		case "$said" in
		*"did not join"*)
			echo "FAIL $generation: and says so: $said"
			failures=$((failures + 1))
			;;
		esac
	done
	sed -i 's/proto = "wpa2"/proto = "wpa2+wpa3"/' "$work/etc/netcfgd.conf"
	sleep 2
	said=$(innc "$ncfg" wifi connect netcfgd-test "$sta_dev" 2>&1 || true)
	began=$(date +%s)
	said=$(innc "$ncfg" wifi connect netcfgd-test "$sta_dev" 2>&1 || true)
	check "the network it is on is joined at once: ${said:-}" \
		"$([ $(($(date +%s) - began)) -lt 10 ] && echo yes || echo no)" yes

	# And netcfgd's own view agrees with the supplicant's, resolved back to
	# the `network` block it came from. A status that cannot name the block
	# means decision 0015 does not hold.
	own=$(innc "$ncfg" wifi status 2>&1 || true)
	contains "ncfg agrees it is associated" "$own" "COMPLETED"
	contains "and names the network block" "$own" "netcfgd-test"

	# **And the other path agrees, which is the check `association.sh` exists
	# for and could not make here.**
	#
	# The two readings above come through the daemon's socket. The probe below
	# comes through the observation path -- netlink, sysfs and the supplicant's
	# control socket -- and the two share only `network_for`. So agreement is
	# evidence the wiring is right, and a disagreement names which side is
	# wrong rather than only that something is. Decision 0153 depends on it:
	# the planner can apply a `network`'s metric over its interface's
	# preference only if the observation knows which network a radio joined.
	#
	# `association.sh` makes this comparison against a REAL association and
	# says in its header that it does nothing to the machine, which is why it
	# is not rigged and why the guest tier cannot run it: there is no real
	# radio there to read. The rig is here, so the comparison belongs here
	# too, against the simulated one.
	probe="$build/examples/live_association"
	if [ -x "$probe" ]; then
		# **Stderr is kept, and the first version discarded it.** The probe
		# refuses without root and refuses without a `desired.json` in the run
		# directory, saying which on stderr -- and `2>/dev/null` turned both
		# into an empty reading, which cost three wrong theories before the
		# message was read.
		# **The run directory is argv[1], not `NCFG_RUN_DIR`.** The probe
		# reads `<run>/desired.json` and takes `<run>` from its first
		# argument, defaulting to `/run/netcfgd` -- so invoked bare inside
		# this rig it looked at the machine's real run directory and said
		# `cannot read /run/netcfgd/desired.json`. `association.sh` runs it
		# bare and is right to: on a live machine the default is the answer.
		observed=$(innc "$probe" "$work/run" 2>"$work/probe.err" || true)
		if [ -z "$observed" ]; then
			# **Vacuity before assertion**: with no rows, "the radio
			# resolves to netcfgd-test" fails for the wrong reason and "only
			# the radio has a network" PASSES for the wrong reason -- which it
			# did, beside the failure, in the run that found this.
			echo "FAIL the observation probe produced no rows to compare"
			sed 's/^/       /' < "$work/probe.err" 2>/dev/null || true
			failures=$((failures + 1))
		else
			got=$(printf '%s\n' "$observed" |
				awk -v want="$sta_dev" '$1 == want { print $3 }')
			check "the observation resolves the association to the same block" \
				"$got" "netcfgd-test"
			# A wired link reporting a network would mean the field was
			# filled from something other than an association, which a check
			# reading only the radio's row cannot see.
			#
			# **What it establishes is one-sided, and saying so is cheaper
			# than overclaiming.** It proves no wired row claims a network;
			# in a rig with no wired row at all it is true without asking
			# anything. The vacuity guard above covers the reading as a whole
			# and not this row's existence, so read it as "nothing else
			# claimed one" rather than as a wired link checked and cleared.
			wired=$(printf '%s\n' "$observed" |
				awk '$2 == "wired" && $3 != "-" { print $1 }')
			check "and nothing but the radio claims a network" "$wired" ""
		fi
	else
		# Loud rather than silent: a comparison that quietly does not happen
		# is the vacuous pass `evidence.md` opens with.
		echo "note no observation probe at $probe, so the two paths were not"
		echo "     compared -- \`make -C c examples\` builds it"
	fi

	scan=$(innc "$ncfg" wifi scan 2>&1 || true)
	contains "a scan finds the access point" "$scan" "netcfgd-test"

	# **And says what kind it is, which nothing checked against a real
	# beacon.** `is_secured`, `is_enterprise` and `is_owe` read the flag
	# string `wpa_supplicant` builds from the RSN element, and those words
	# are assembled at run time -- they are not literals anybody can read
	# out of the binary the way `CTRL-EVENT-CONNECTED`'s format string was.
	# So the only way to know netcfgd reads them right is an access point
	# that is really beaconing.
	#
	# This one is `key_mgmt=SAE WPA-PSK` with `proto=RSN`, so the answer is
	# `secured`: it needs a credential, it is not 802.1X, and it is not
	# opportunistic wireless encryption. A client showing any of the other
	# three asks the operator for the wrong thing, or for nothing.
	kind=$(printf '%s\n' "$scan" | grep "netcfgd-test" | head -1)
	case "$kind" in
	*secured*) echo "ok   and calls it secured, which is what it is" ;;
	*)
		echo "FAIL the scan misreads what kind of network it found"
		echo "       the row: $kind"
		echo "       every row:"
		printf '%s\n' "$scan" | sed 's/^/         /'
		failures=$((failures + 1))
		;;
	esac
fi

# --------------------------------------------------------- and then an address
#
# **Associating is not having a network, and the gap between them is where the
# reported fault lived.** "When I start netcfgd, ping stops working" is about
# the step after joining: everything above proves the radio joins, and nothing
# above proves a packet can leave. The wireless tests had no radio and the DHCP
# tests had no radio either -- they run over veth -- so the join and the lease
# had never been exercised together.
#
# dnsmasq serves the access point side. It is optional: a missing one skips
# this phase and leaves the association result standing, which is the same
# bargain `ap.sh` makes for hostapd. Not run at all if the station never
# associated, because a lease that fails for want of an association would be
# reported as a DHCP fault.
if [ "$state" = COMPLETED ]; then
	dnsmasq=$(find_in_sbin dnsmasq || true)
	client=$(find_in_sbin dhcpcd || true)
	if [ -z "$dnsmasq" ]; then
		echo "note: no dnsmasq, so the address half is not run \
(apt install dnsmasq-base | apk add dnsmasq)"
	elif [ -z "$client" ]; then
		echo "note: no dhcpcd, so the address half is not run \
(apt install dhcpcd-base | apk add dhcpcd)"
	else
		inns "$ip" addr add 10.55.0.1/24 dev "$ap_dev"
		# Left to daemonise rather than backgrounded with `&`. A background
		# job forks a subshell this script would then have to kill by name,
		# which is the mistake the comment in cleanup() is about; a process
		# that puts itself in the namespace is found by `ip netns pids` and
		# reaped with everything else.
		inns "$dnsmasq" --log-facility="$work/dnsmasq.log" \
			--pid-file="$work/dnsmasq.pid" \
			--dhcp-leasefile="$work/dnsmasq.leases" \
			--user=root --interface="$ap_dev" --bind-interfaces \
			--no-resolv --port=0 \
			--dhcp-range=10.55.0.100,10.55.0.120,255.255.255.0,120 \
			>> "$work/dnsmasq.out" 2>&1 ||
			die "dnsmasq would not start: $(cat "$work/dnsmasq.out" 2>/dev/null)"

		# Ask for a lease on the interface that is already associated. The
		# document is rewritten rather than written this way from the start,
		# so that a DHCP failure cannot take the association checks with it.
		# Rewritten whole rather than patched with `sed`. The interface
		# block carries the `roam` hook now, so it is no longer one line and
		# a substitution keyed on its shape silently matched nothing -- which
		# the guard below caught on the first run after the hook went in.
		cat > "$work/etc/netcfgd.conf" <<CONF
device $sta_dev {
	wifi { backend = "wpa_supplicant"; autoconnect = true }
}

network "netcfgd-test" {
	wifi   { psk = "@secret:test"; proto = "wpa2+wpa3" }
	# So there is an -m for netcfgd to pass and to record. Without one it
	# starts the client with no metric at all, which is the ordinary machine
	# and exercises nothing of 0241.
	metric = 300
	config = "null"
}

interface $sta_dev {
	config = "dhcp"
	on roam {
	echo "roam bssid=\$NCFG_BSSID" >> $roamlog
	}
}
CONF
		grep -q "config = \"dhcp\"" "$work/etc/netcfgd.conf" ||
			die "the document was not rewritten, so this would test nothing"

		out=$(innc "$ncfg" apply 2>&1 || true)
		waited=0
		addr=
		until [ -n "$addr" ]; do
			addr=$(inns "$ip" -4 -o addr show dev "$sta_dev" 2>/dev/null |
				sed -n 's/.*inet \(10\.55\.0\.[0-9]*\)\/.*/\1/p')
			waited=$((waited + 1))
			if [ "$waited" -gt 300 ]; then
				echo "FAIL never got an address over the radio"
				echo "       ncfg apply said: $out"
				echo "       dnsmasq log:"
				sed 's/^/         /' "$work/dnsmasq.log" 2>/dev/null | tail -10
				failures=$((failures + 1))
				break
			fi
			sleep 0.1
		done

		if [ -n "$addr" ]; then
			echo "ok   took a DHCP lease over the radio ($addr)"
			# **What netcfgd started the client with, read back (0241).**
			# The first version of that change took it out of
			# `/proc/<pid>/cmdline`, where `pid_by_marker` finds a
			# supplicant -- and dhcpcd rewrites its command line to
			# `dhcpcd: <iface> [ip4]`, so it read nothing on every machine
			# and changed nothing at all. A silent absence is this record's
			# failure mode and looks exactly like a tree with no fault in
			# it, so it is checked here against a real dhcpcd rather than
			# only in a unit test against a directory.
			recorded=$(cat "$work/run/dhcpcd/$sta_dev.metric" 2>/dev/null || true)
			check "and recorded the metric it started the client with" \
				"$recorded" "300"
			# And the client used it, which is the other half: a record of
			# a metric the client ignored would be worse than none.
			installed=$(inns ip -4 route show dev "$sta_dev" 2>/dev/null |
				sed -n 's/.*metric \([0-9]*\).*/\1/p' | head -1)
			check "and the lease route carries it" "$installed" "300"
			# The server's own record has to agree. An address on the
			# interface with no lease behind it is what a link-local
			# autoconfiguration looks like, and it would pass the check above.
			if grep -q "$addr" "$work/dnsmasq.leases" 2>/dev/null; then
				echo "ok   and dnsmasq recorded the lease it handed out"
			else
				echo "FAIL the address is not in dnsmasq's lease file"
				failures=$((failures + 1))
			fi
			# **And the host's lease directory is untouched.** This is
			# the check the tmpfs above exists for, and without it the
			# mount could fail silently and nothing would say so.
			host_leases_after=$(ls /var/lib/dhcpcd 2>/dev/null | sort)
			if [ "$host_leases_before" = "$host_leases_after" ]; then
				echo "ok   and wrote no lease into the host's /var/lib/dhcpcd"
			else
				echo "FAIL this test wrote into the host's /var/lib/dhcpcd"
				echo "       before: $host_leases_before"
				echo "       after:  $host_leases_after"
				# **Which namespace did it escape from.** The daemon
				# verified its own tmpfs before exec'ing, so a lease on
				# the host means dhcpcd is not in the daemon's mount
				# namespace -- and the only ways out of one are setns
				# and unshare. Compare them rather than reason about it.
				for pid in $("$ip" netns pids "$ns" 2>/dev/null); do
					comm=$(cat "/proc/$pid/comm" 2>/dev/null)
					case "$comm" in
					netcfgd | dhcpcd)
						echo "       $comm[$pid] mnt=$(readlink "/proc/$pid/ns/mnt" 2>/dev/null)"
						;;
					esac
				done
				echo "       this shell mnt=$(readlink /proc/$$/ns/mnt)"
				echo "       daemon said:"
				sed 's/^/         /' "$work/daemon.log" 2>/dev/null | head -8
				failures=$((failures + 1))
			fi
			# And a packet actually crosses the simulated air.
			#
			# **A missing `ping` is said as a missing `ping`.** Without this
			# the check reported "cannot reach the access point" on a guest
			# whose image simply had no `iputils-ping`, which is the
			# false-negative this file's own preflight comments are about:
			# a tool that is not there is not a network that does not work.
			# Met in a hull vm, where the image is a package list somebody
			# wrote and `ping` was not on it.
			if ! command -v ping >/dev/null 2>&1 &&
			    ! [ -x /bin/ping ] && ! [ -x /usr/bin/ping ]; then
				echo "note: no ping, so the packet across the air is not \
checked (apt install iputils-ping | apk add iputils-ping)"
			elif inns ping -c 1 -W 2 10.55.0.1 >/dev/null 2>&1; then
				echo "ok   and reaches the access point over the air"
			else
				echo "FAIL cannot reach the access point at 10.55.0.1"
				failures=$((failures + 1))
			fi
		fi
	fi
fi

# ------------------------------------------------------ choosing between them
#
# **Two saved networks in range, and the document says which one to prefer.**
# `metric` decides it -- *lower* wins, which is a route metric's convention --
# and netcfgd derives the supplicant's own `priority` from it, which runs the
# other way up (0154).
#
# **This block said `priority` and had been failing since that rename.** The
# document stopped accepting the key, so every run got two compile diagnostics,
# no supplicant, and `did not move to the preferred network (on: none)` after
# forty seconds of polling. It is the only test in this tree that produces a
# real association, and half of it was dead: live scripts are not in `make
# check`, so nothing read the output. That is the argument for the coverage
# gate this round adds, made by the file the gate is protecting.
#
# Deliberately after the checks above and on a rewritten document, so that a
# failure to prefer cannot take the association and lease results with it.
if [ "$state" = COMPLETED ]; then
	cat > "$work/ap2/ap.conf" <<CONF
ctrl_interface=$work/ap2/ctrl
update_config=0

network={
	ssid="netcfgd-better"
	mode=2
	frequency=2412
	key_mgmt=SAE WPA-PSK
	proto=RSN
	ieee80211w=1
	psk="$passphrase"
}
CONF
	inns "$supplicant" -B -Dnl80211 -i "$ap2_dev" -c "$work/ap2/ap.conf" \
		> "$work/ap2/log" 2>&1 || die "could not start the second access point"

	waited=0
	ap2_state=
	until [ "$ap2_state" = COMPLETED ]; do
		ap2_state=$(inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" status 2>/dev/null |
			sed -n 's/^wpa_state=//p')
		waited=$((waited + 1))
		if [ "$waited" -gt 150 ]; then
			echo "FAIL the second access point never came up (last: ${ap2_state:-none})"
			failures=$((failures + 1))
			break
		fi
		sleep 0.1
	done

	if [ "$ap2_state" = COMPLETED ]; then
		echo "ok   a second access point is beaconing"

		# Both networks, and the one the station is *not* on is preferred.
		# Written that way round on purpose: if the document is ignored
		# entirely the station stays where it is, which is the failure this
		# is looking for rather than a pass it could fall into.
		cat > "$work/etc/netcfgd.conf" <<CONF
device $sta_dev {
	wifi { backend = "wpa_supplicant"; autoconnect = true }
}

network "netcfgd-test" {
	wifi   { psk = "@secret:test"; proto = "wpa2+wpa3" }
	metric = 100
	config = "null"
}

network "netcfgd-better" {
	wifi   { psk = "@secret:test"; proto = "wpa2+wpa3" }
	metric = 1
	config = "null"
}

interface $sta_dev {
	config = "dhcp"
	on roam {
	echo "roam bssid=\$NCFG_BSSID" >> $roamlog
	}
}
CONF
		# **The supplicant is stopped first, and that is a finding rather
		# than a convenience.** `populate_supplicant` has one caller: the
		# `backend.start` handler. Networks reach the supplicant when it is
		# started and at no other time, so a `network` block added to the
		# document afterwards is never pushed and `ncfg apply` correctly
		# reports "nothing to do" -- measured, with the second network
		# absent from `list_networks` entirely.
		#
		# Decision 0015 says networks arrive "at apply time ... and are
		# removed by REMOVE_NETWORK when the document stops asking for
		# them", which describes a reconcile the planner has no operation
		# for. The document and the code disagree; that is the holder's to
		# settle, not this test's.
		#
		# So this stops the supplicant to get a fresh populate, which makes
		# the check below honest about what it proves: **that netcfgd
		# expresses the document's preference correctly**, not that it
		# notices a document changing under a running supplicant.
		# **Wait for the process, not for the socket.** The first version
		# polled the control socket and stopped as soon as it stopped
		# answering, which is earlier than the supplicant exiting -- so the
		# apply below found a pid that was still alive with no socket
		# behind it, classified it as running-and-silent, and refused to
		# kill a daemon that might only be busy. That refusal is correct
		# and is the guard working; the test was asking the wrong question.
		sta_pid=$(cat "$work/run/supplicant/$sta_dev.pid" 2>/dev/null)
		inns "$cli" -p "$work/ctrl" -i "$sta_dev" terminate > /dev/null 2>&1 || true
		waited=0
		while [ -n "$sta_pid" ] && kill -0 "$sta_pid" 2>/dev/null; do
			waited=$((waited + 1))
			if [ "$waited" -gt 150 ]; then
				echo "FAIL the supplicant did not exit after TERMINATE"
				failures=$((failures + 1))
				break
			fi
			sleep 0.1
		done
		# `--restart-wedged`, which netcfgd itself names in the refusal.
		#
		# **A supplicant that exits cleanly removes its own pid file, and
		# netcfgd reads a missing pid file as "cannot tell" rather than as
		# "gone".** So it stays `running`, the silent socket makes it
		# `running and silent`, and the restart is refused: the radio is
		# unconfigurable until somebody passes this flag.
		#
		# That is a real gap and not this test's to close. The obvious fix
		# is the one `read_backend_liveness` warns against, since reading
		# an absent pid file as "not running" would start a second dhcpcd
		# on every machine where netcfgd holds no file for one. Any fix has
		# to be per-backend -- `pid_by_marker` answers for a supplicant and
		# 0143 says it cannot for dhcpcd -- so it touches 0080, 0140 and
		# 0143 together.
		out=$(innc "$ncfg" apply --restart-wedged "$sta_dev" 2>&1 || true)

		waited=0
		chosen=
		until [ "$chosen" = netcfgd-better ]; do
			chosen=$(inns "$cli" -p "$work/ctrl" -i "$sta_dev" status 2>/dev/null |
				sed -n 's/^ssid=//p')
			waited=$((waited + 1))
			if [ "$waited" -gt 400 ]; then
				echo "FAIL did not move to the preferred network \
(on: ${chosen:-none})"
				echo "       ncfg apply said: $out"
				echo "       pid file: $work/run/supplicant/$sta_dev.pid"
				echo "       exists:   $([ -e "$work/run/supplicant/$sta_dev.pid" ] &&
					echo yes || echo NO)"
				echo "       contents: $(cat "$work/run/supplicant/$sta_dev.pid" 2>/dev/null |
					tr -d '\n')"
				echo "       captured: ${sta_pid:-<empty>}"
				echo "       supplicants alive in the namespace:"
				for q in $("$ip" netns pids "$ns" 2>/dev/null); do
					case "$(cat "/proc/$q/comm" 2>/dev/null)" in
					wpa_supplicant)
						echo "         $q $(tr '\0' ' ' < "/proc/$q/cmdline" |
							cut -c1-90)"
						;;
					esac
				done
				echo "       the supplicant knows:"
				inns "$cli" -p "$work/ctrl" -i "$sta_dev" list_networks 2>&1 |
					sed 's/^/         /'
				failures=$((failures + 1))
				break
			fi
			sleep 0.1
		done

		if [ "$chosen" = netcfgd-better ]; then
			echo "ok   preferred the better-metric network of the two"
			echo "note: proved on a freshly started supplicant. A network"
			echo "note:   added to the document under a running one is not"
			echo "note:   pushed at all -- see the comment above."
			# And both are still configured: preferring one must not be
			# implemented by forgetting the other, which would look
			# identical from `status` alone and break the moment the
			# preferred network went away.
			known=$(inns "$cli" -p "$work/ctrl" -i "$sta_dev" list_networks 2>&1)
			case "$known" in
			*netcfgd-test*)
				echo "ok   and still knows the one it left"
				;;
			*)
				echo "FAIL the network it left is no longer configured"
				echo "$known" | sed 's/^/       /'
				failures=$((failures + 1))
				;;
			esac
		fi
	fi
fi

# --------------------------------------------------- a roam, and what is not one
#
# **The thing no fixture could ever tell us, on radios this file already had.**
# A roam is `wpa_supplicant` picking a different access point *on the same
# network*, and until 0239 netcfgd called any `CONNECTED` naming a different
# address a roam -- so leaving one network for another fired the `roam` hooks
# with a reason that was not true.
#
# Nothing could catch that. `roam.sh` drives a fake whose events netcfgd's own
# author wrote, and it hard-coded the network id the real protocol carries. The
# machinery to produce the real thing was already here: three radios, two of
# them access points, loaded by this script since it was written. Both halves
# below are checks nobody asked these radios for.
#
# Order matters. The negative runs first, on the supplicant the block above left
# running, because a network change made by restarting the supplicant would pass
# it for the wrong reason -- a fresh supplicant has nothing to have moved from,
# so no roam fires whatever the rule says.
roams() {
	grep -c '^roam ' "$roamlog" 2>/dev/null || true
}

bssid_now() {
	inns "$cli" -p "$work/ctrl" -i "$sta_dev" status 2>/dev/null |
		sed -n 's/^bssid=//p'
}

ssid_now() {
	inns "$cli" -p "$work/ctrl" -i "$sta_dev" status 2>/dev/null |
		sed -n 's/^ssid=//p'
}

state_now() {
	inns "$cli" -p "$work/ctrl" -i "$sta_dev" status 2>/dev/null |
		sed -n 's/^wpa_state=//p'
}

# Busy time of a process in jiffies: utime plus stime.
#
# **Parsed after the last `)`, not by field number from the start.** Field 2 of
# `/proc/<pid>/stat` is the command in parentheses, and a command containing a
# space or a bracket shifts every positional field after it -- so counting from
# the beginning reads the wrong two numbers for exactly the processes whose
# names are unusual. After the last `)` the remainder starts at the state
# field, which puts utime at 12 and stime at 13.
cpu_jiffies() {
	stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
	set -- ${stat##*') '}
	[ "$#" -ge 13 ] || return 1
	echo $((${12} + ${13}))
}

# The pid of a process in the test namespace, by its `comm`.
pid_in_ns() {
	for p in $("$ip" netns pids "$ns" 2>/dev/null); do
		if [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$1" ]; then
			echo "$p"
			return 0
		fi
	done
	return 1
}

# **Was it working?** Said of a named process, over two reads a second apart,
# and printed where a timing check has just given up.
#
# **One direction only, and the control is why.** Tested against a busy loop
# (112 to 208 jiffies over a second) and an idle `sleep` (0 to 0): rising cpu
# proves a process was working, and a flat figure proves nothing at all,
# because an event-driven daemon waiting on a socket is indistinguishable from
# a wedged one by cpu. The first version of this said a flat figure meant
# wedged. That is the trap of a control that separates the two cases you
# thought of -- busy against stopped -- while the case that matters,
# healthy-and-idle against wedged, is not separated by the instrument at all.
#
# So this claims the positive and refuses the negative. `hull stats --guest` is
# the mirror image and the two are complementary in the opposite directions to
# the obvious one: guest-WIDE cpu always rises on a live machine, so flat means
# wedged and rising says little; a single process is the other way round.
#
# This exists because of a run that cost a day. After this rig's images became
# `hull build` ones its guest root became plain 9p, every write crossed to the
# host, and the payload measured a build path 14 times slower than before. The
# two roam checks below then failed on an image whose packages were identical
# to the working one's: the supplicant was alive and the window was simply too
# short for that machine. Nothing in the failure said so, so the fault looked
# like netcfgd's.
#
# The window is still the bound -- a check has to end -- but it is no longer
# the whole verdict. A failure beside a rising figure is this machine being too
# slow, which is a different report from the same failure with nothing beside
# it.
#
# It prints and judges nothing: a diagnosis belongs beside a failure, and a
# check that passed because a process was busy would be a check that cannot
# fail.
say_if_busy() {
	marker=$1
	pid=$(pid_in_ns "$marker") || {
		echo "       $marker is not in the namespace at all, so it is not slow -- it is gone"
		return 0
	}
	first=$(cpu_jiffies "$pid") || {
		echo "       $marker[$pid] has no readable /proc entry, so it exited between the two reads"
		return 0
	}
	sleep 1
	second=$(cpu_jiffies "$pid") || {
		echo "       $marker[$pid] exited while being measured"
		return 0
	}
	if [ "$second" -gt "$first" ]; then
		echo "       $marker[$pid] used $((second - first)) more jiffies over one second,"
		echo "       so it was working: suspect this machine being too slow for the"
		echo "       window rather than the supplicant being stuck"
	else
		echo "       $marker[$pid] used no cpu over one second, which says nothing on"
		echo "       its own -- a daemon waiting on a socket is idle, not stuck. It is"
		echo "       alive, and why it did not act is the question"
	fi
}

if [ "${chosen:-}" = netcfgd-better ]; then
	before_roams=$(roams)
	left_bssid=$(bssid_now)

	# `ncfg wifi connect` is `SELECT_NETWORK` on the running supplicant, so
	# the station leaves one network for another without the connection the
	# roam watcher is attached to going anywhere. A different access point and
	# a different network: every test the old rule applied, and no roam.
	innc "$ncfg" wifi connect netcfgd-test "$sta_dev" > "$work/connect.log" 2>&1 ||
		echo "note: ncfg wifi connect said $(cat "$work/connect.log")"

	waited=0
	moved=
	until [ "$moved" = netcfgd-test ]; do
		moved=$(ssid_now)
		waited=$((waited + 1))
		[ "$waited" -gt 400 ] && break
		sleep 0.1
	done

	if [ "$moved" = netcfgd-test ]; then
		echo "ok   moved to the other network on a running supplicant"
		# The watcher runs on its own thread and the hook runs on the
		# loop, so give both a tick to have fired if they were going to.
		# Waiting is what makes the absence below mean something.
		sleep 3
		check "and leaving one network for another is not a roam" \
			"$(roams)" "$before_roams"
		[ "$(bssid_now)" = "$left_bssid" ] &&
			echo "note: the two access points share an address, so the \
negative above proves less than it looks"
	else
		echo "FAIL never moved to the other network (on: ${moved:-none})"
		failures=$((failures + 1))
	fi

	# And now a real one: the second access point joins the network the
	# station is on, and the one it is associated with goes away. Same
	# network, different access point, which is the sentence the hook's
	# documentation uses.
	if [ "$moved" = netcfgd-test ]; then
		inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" terminate > /dev/null 2>&1 || true
		sleep 1
		cat > "$work/ap2/ap.conf" <<CONF
ctrl_interface=$work/ap2/ctrl
update_config=0

network={
	ssid="netcfgd-test"
	mode=2
	frequency=2412
	key_mgmt=SAE WPA-PSK
	proto=RSN
	ieee80211w=1
	psk="$passphrase"
}
CONF
		inns "$supplicant" -B -Dnl80211 -i "$ap2_dev" -c "$work/ap2/ap.conf" \
			> "$work/ap2/log2" 2>&1 || die "could not restart the second access point"
		waited=0
		ap2_state=
		until [ "$ap2_state" = COMPLETED ]; do
			ap2_state=$(inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" status 2>/dev/null |
				sed -n 's/^wpa_state=//p')
			waited=$((waited + 1))
			[ "$waited" -gt 200 ] && break
			sleep 0.1
		done

		if [ "$ap2_state" != COMPLETED ]; then
			echo "FAIL the second access point never rejoined the first network"
			failures=$((failures + 1))
		else
			echo "ok   two access points are beaconing one network"
			was_on=$(bssid_now)
			before_roams=$(roams)

			# Taking the current one away is the trigger. hwsim radios
			# all hear each other equally, so there is no "louder" access
			# point to move towards and no signal to attenuate; what is
			# left is the honest case the hook exists for, which is the
			# access point you were on going off the air.
			inns "$cli" -p "$work/ap/ctrl" -i "$ap_dev" terminate > /dev/null 2>&1 || true

			# **`wpa_state` as well as the address, because the address
			# alone is a proxy.** `STATUS` reports a `bssid` while the
			# station is still *trying* one, so the first version of this
			# read an association that had not happened -- and then failed
			# on the roam count, which is the confusing way round. The
			# supplicant on this machine was refused by the second access
			# point with status 53 (`INVALID_PMKID`) and retried, so there
			# is a real window where the address has moved and the station
			# is not on it.
			waited=0
			landed=
			until [ -n "$landed" ] && [ "$landed" != "$was_on" ]; do
				if [ "$(ssid_now)" = netcfgd-test ] &&
					[ "$(state_now)" = COMPLETED ]; then
					landed=$(bssid_now)
				fi
				waited=$((waited + 1))
				[ "$waited" -gt 1800 ] && break
				sleep 0.1
			done

			if [ -n "$landed" ] && [ "$landed" != "$was_on" ]; then
				echo "ok   reassociated to the other access point on the same network"
				sleep 3
				if [ "$(roams)" != "$((before_roams + 1))" ]; then
					echo "       was on $was_on, landed on $landed"
					echo "       the roam log holds:"
					sed 's/^/         /' "$roamlog"
					echo "       what the daemon saw, in full:"
					sed 's/^/         /' "$work/daemon.log"
					echo "       and the supplicant's own view now:"
					inns "$cli" -p "$work/ctrl" -i "$sta_dev" status 2>&1 |
						sed 's/^/         /'
					echo "       the document it was running:"
					sed 's/^/         /' "$work/etc/netcfgd.conf"
				fi
				check "and that is a roam" "$(roams)" "$((before_roams + 1))"
				check "named by the access point it moved to" \
					"$(grep -c "bssid=$landed" "$roamlog" || true)" 1
			else
				echo "FAIL never moved to the other access point \
(was ${was_on:-none}, now ${landed:-none})"
				echo "       the window was $((waited / 10))s, and what the supplicant was doing in it:"
				say_if_busy wpa_supplicant
				failures=$((failures + 1))
			fi
		fi
	fi
fi

# ------------------------------------------------- netcfgd's own station (0348)
#
# An open network joined by netcfgd itself, over nl80211, with no supplicant: its
# first step. The second radio's access point is made an open one.
inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" terminate > /dev/null 2>&1 || true
sleep 1
cat > "$work/ap2/open.conf" <<CONF
ctrl_interface=$work/ap2/ctrl
update_config=0

network={
	ssid="netcfgd-open"
	mode=2
	frequency=2412
	key_mgmt=NONE
}
CONF
inns "$supplicant" -B -Dnl80211 -i "$ap2_dev" -c "$work/ap2/open.conf" \
	> "$work/ap2/open.log" 2>&1 || die "could not start the open access point"
cat > "$work/etc/netcfgd.conf" <<CONF
device $sta_dev {
	wifi { backend = "netcfgd" }
}

network "netcfgd-absent" {
	wifi   { open = true }
	metric = 1
	config = "null"
}

network "netcfgd-open" {
	wifi   { open = true }
	metric = 10
	config = "null"
}

interface $sta_dev {
	config = "null"
}
CONF
# The daemon takes a changed configuration up by itself, so the join may be made
# before anybody asks; `apply` is there for when it was not.
sleep 2
innc "$ncfg" apply > "$work/apply-own.log" 2>&1 || {
	echo "FAIL the apply for netcfgd's own station did not succeed"
	sed 's/^/       /' "$work/apply-own.log"
	failures=$((failures + 1))
}
joined_open() {
	waited=0
	link_now=
	until printf '%s' "$link_now" | grep -q "$1" || [ "$waited" -gt "$2" ]; do
		link_now=$(inns "$iw" dev "$sta_dev" link 2>&1 || true)
		waited=$((waited + 1))
		sleep 0.1
	done
}
joined_open 'SSID: netcfgd-open' 200
contains "the radio is joined to the open network it hears, by netcfgd" "$link_now" \
	"SSID: netcfgd-open"
check "  with no supplicant on it" \
	"$(ls "$work/ctrl" 2>/dev/null | grep -cx "$sta_dev" || true)" 0
sleep 1
check "  and nothing is left to do" "$(innc "$ncfg" plan 2>/dev/null | head -n 1 || true)" \
	"nothing to do"
said=0
grep -q "join $sta_dev to the open network netcfgd-open" "$work/daemon.log" || said=1
check "  which netcfgd says it did" "$said" 0
# The network goes, and comes back: joined again with nobody asking.
inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" terminate > /dev/null 2>&1 || true
joined_open 'Not connected' 300
contains "with the access point gone, the radio is in no network" "$link_now" "Not connected"
inns "$supplicant" -B -Dnl80211 -i "$ap2_dev" -c "$work/ap2/open.conf" \
	> "$work/ap2/open2.log" 2>&1 || die "could not start the open access point again"
joined_open 'SSID: netcfgd-open' 900
contains "  and back, it is joined again by itself" "$link_now" "SSID: netcfgd-open"

# A network with a passphrase, held by netcfgd's own station, a process of its own
# (10.1091): the first access point's, WPA2 and WPA3 with management frames optional.
# Started again with CCMP named for both ciphers: left to its defaults this access point
# offers TKIP to everybody, which netcfgd's station refuses (10.1080), and the roam above
# took it off the air in any case.
inns "$cli" -p "$work/ap/ctrl" -i "$ap_dev" terminate > /dev/null 2>&1 || true
sleep 1
sed 's/^\tproto=RSN$/\tproto=RSN\n\tpairwise=CCMP\n\tgroup=CCMP/' "$work/ap/ap.conf" > "$work/ap/ccmp.conf"
inns "$supplicant" -B -Dnl80211 -i "$ap_dev" -c "$work/ap/ccmp.conf" \
	> "$work/ap/again.log" 2>&1 || die "could not start the first access point again"
waited=0
until inns "$cli" -p "$work/ap/ctrl" -i "$ap_dev" status 2>/dev/null | grep -q '^wpa_state=COMPLETED' ||
	[ "$waited" -gt 150 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
check "the first access point is up again, with CCMP alone" \
	"$(grep -c 'group=CCMP' "$work/ap/ccmp.conf")" 1
cat > "$work/etc/netcfgd.conf" <<CONF
device $sta_dev {
	wifi { backend = "netcfgd" }
}

network "netcfgd-gone" {
	wifi   { psk = "@secret:test" }
	metric = 0
	config = "null"
}

network "netcfgd-test" {
	wifi   { psk = "@secret:test"; proto = "wpa2+wpa3" }
	metric = 1
	config = "null"
}

network "netcfgd-open" {
	wifi   { open = true }
	metric = 10
	config = "null"
}

interface $sta_dev {
	config = "null"
}
CONF
sleep 2
innc "$ncfg" apply > "$work/apply-station.log" 2>&1 || {
	echo "FAIL the apply for netcfgd's station did not succeed"
	sed 's/^/       /' "$work/apply-station.log"
	failures=$((failures + 1))
}
station_said() { cat "$work/run/station/$sta_dev.state" 2>/dev/null || true; }
until_said() { # $1 the start of the state, $2 tenths of a second
	waited=0
	until station_said | grep -q "^$1" || [ "$waited" -gt "$2" ]; do
		waited=$((waited + 1))
		sleep 0.1
	done
}
until_said up 300
contains "a network with a WPA2 passphrase is held by netcfgd's own station" "$(station_said)" "up "
link_now=$(inns "$iw" dev "$sta_dev" link 2>&1 || true)
contains "  in the network it names" "$link_now" "SSID: netcfgd-test"
check "  with no supplicant on it" \
	"$(ls "$work/ctrl" 2>/dev/null | grep -cx "$sta_dev" || true)" 0
station_pid=$(cat "$work/run/station/$sta_dev.pid" 2>/dev/null || true)
contains "  a process of its own" "$(cat /proc/"${station_pid:-0}"/cmdline 2>/dev/null | tr '\0' ' ')" \
	"netcfgd-station"
contains "  the first heard of its networks, the one before it not being on the air, as ncfg status says" \
	"$(innc "$ncfg" status 2>&1 || true)" "netcfgd's own station on $sta_dev: joined \`netcfgd-test\`, by the access point"
contains "  and ncfg wifi status, which the window asks, answers for it with no supplicant" \
	"$(innc "$ncfg" wifi status "$sta_dev" 2>&1 || true)" "netcfgd's own station: joined \`netcfgd-test\`"
check "  whose file holds no passphrase" "$(grep -c "$passphrase" "$work/run/station/$sta_dev.conf" || true)" 0
sleep 1
check "  and nothing is left to do" "$(innc "$ncfg" plan 2>/dev/null | head -n 1 || true)" "nothing to do"
# The network before it comes on the air, where the open one was: the station, looking for
# it every two minutes while it holds the one after, leaves for it.
inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" terminate > /dev/null 2>&1 || true
cat > "$work/ap2/gone.conf" <<CONF
ctrl_interface=$work/ap2/ctrl
update_config=0

network={
	ssid="netcfgd-gone"
	mode=2
	frequency=2412
	key_mgmt=WPA-PSK
	proto=RSN
	pairwise=CCMP
	group=CCMP
	psk="$passphrase"
}
CONF
sleep 1
inns "$supplicant" -B -Dnl80211 -i "$ap2_dev" -c "$work/ap2/gone.conf" \
	> "$work/ap2/gone.log" 2>&1 || die "could not start the access point of the network before it"
gone_hex=$(printf 'netcfgd-gone' | od -An -tx1 | tr -d ' \n')
until_said "up [0-9a-f:]* $gone_hex" 1500
contains "the network before it comes on the air, and the station leaves for it by itself" \
	"$(station_said)" " $gone_hex"
contains "  as ncfg status says" "$(innc "$ncfg" status 2>&1 || true)" "joined \`netcfgd-gone\`"
inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" terminate > /dev/null 2>&1 || true
until_said "up [0-9a-f:]* $(printf 'netcfgd-test' | od -An -tx1 | tr -d ' \n')" 600
contains "  and with it gone again, the one after it is held again" "$(station_said)" "up "
# Back with another passphrase than the store's: heard, left for, refused -- and passed
# for the next, which is held again and not left for it again in this round.
sed "s/^\tpsk=.*/\tpsk=\"not-the-passphrase\"/" "$work/ap2/gone.conf" > "$work/ap2/wrong.conf"
inns "$supplicant" -B -Dnl80211 -i "$ap2_dev" -c "$work/ap2/wrong.conf" \
	> "$work/ap2/wrong.log" 2>&1 || die "could not start the access point with another passphrase"
waited=0
until grep -q "netcfgd-gone heard and not joined" "$work/run/station/$sta_dev.log" 2>/dev/null ||
	[ "$waited" -gt 1700 ]; do
	waited=$((waited + 1))
	sleep 0.1
done
contains "  one before it that refuses the passphrase is passed for the next" \
	"$(cat "$work/run/station/$sta_dev.log" 2>/dev/null || true)" "netcfgd-gone heard and not joined"
until_said "up [0-9a-f:]* $(printf 'netcfgd-test' | od -An -tx1 | tr -d ' \n')" 600
contains "  which is held again" "$(station_said)" "up "
inns "$cli" -p "$work/ap2/ctrl" -i "$ap2_dev" terminate > /dev/null 2>&1 || true
sleep 1
inns "$supplicant" -B -Dnl80211 -i "$ap2_dev" -c "$work/ap2/open.conf" \
	> "$work/ap2/open3.log" 2>&1 || die "could not start the open access point again"
# Another passphrase in the store: the station is started again with it, and says so.
printf 'not-the-passphrase' > "$work/etc/secrets/test"
innc "$ncfg" apply > "$work/apply-station2.log" 2>&1 || true
# WPA2's keys are not agreed then, and WPA3's access point refuses the station.
until_said "ended \(no-keys\|turned-away\)" 400
contains "another passphrase is started again with, and the station is not let in" "$(station_said)" \
	"ended "
contains "  and ncfg status names the likely cause" "$(innc "$ncfg" status 2>&1 || true)" \
	"another passphrase"
contains "  and so does ncfg wifi status" "$(innc "$ncfg" wifi status "$sta_dev" 2>&1 || true)" \
	"another passphrase"
printf '%s' "$passphrase" > "$work/etc/secrets/test"
innc "$ncfg" apply > "$work/apply-station3.log" 2>&1 || true
until_said up 600
contains "  and the right one back, it is up again" "$(station_said)" "up "
# Taken out of the configuration, the station goes, and the radio with it.
sed -i '/network "netcfgd-test"/,/^}/d; /network "netcfgd-gone"/,/^}/d' "$work/etc/netcfgd.conf"
sleep 2
innc "$ncfg" apply > "$work/apply-station4.log" 2>&1 || true
waited=0
while [ -e "/proc/${station_pid:-0}" ] && [ "$waited" -lt 100 ]; do waited=$((waited + 1)); sleep 0.1; done
check "with the network taken out, the station has gone" "$([ -e "/proc/${station_pid:-0}" ] && echo 1 || echo 0)" 0
joined_open 'SSID: netcfgd-open' 300
contains "  and the open network is joined in its place" "$link_now" "SSID: netcfgd-open"

echo
if [ "$failures" -eq 0 ]; then
	echo "hwsim.sh: all checks passed"
else
	echo "hwsim.sh: $failures failed"
	exit 1
fi
