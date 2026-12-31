#!/bin/sh
# Choose which daemon configures this machine's network, and make it stick.
#
#     netcfgd_select.sh [netcfgd|back|networkmanager|networkd|connman|ifupdown|none]
#
# Run with no argument it selects netcfgd, which is what `postinst` does: a
# machine that installed netcfgd gets netcfgd, not a program sitting next to
# whatever was already fighting for the interfaces.
#
# WHY THIS IS A SCRIPT AND NOT A LINE IN postinst
#   Because it has to run in the other direction too. `prerm` calls it with
#   `none` to unmask everything on the way out -- prerm and not postrm, because
#   dpkg deletes this script before postrm runs, as debian/postrm records -- without that, removing
#   netcfgd would leave a machine whose every network daemon is masked and no
#   way back onto the network. And an operator who wants NetworkManager back
#   for an afternoon runs `netcfgd_select.sh networkmanager` rather than
#   reconstructing six systemctl invocations from memory.
#
# WHAT IT DOES BEYOND stop AND disable
#   Stopping a network daemon does not undo what it left behind, and the
#   leftovers are what make the next daemon fail in ways nobody can read:
#
#     * **Its runtime claim.** NetworkManager writes
#       /run/NetworkManager/devices/<ifindex> and systemd-networkd writes
#       /run/systemd/netif/links/<ifindex>. Neither is removed when the daemon
#       stops -- NM's unit has no RuntimeDirectory= and networkd sets
#       RuntimeDirectoryPreserve=yes. netcfgd reads those files to decide
#       whether somebody else holds an interface, so a stopped NM went on
#       holding every interface for ever and netcfgd declined them all. That
#       is decision 0145, and it cost the copyright holder days: the guard
#       against two daemons fighting produced a machine with no daemon on it.
#
#     * **Its children.** A supplicant or a DHCP client started by NM is not
#       stopped with NM -- `KillMode=process` leaves them -- so the radio is
#       still held by a process whose parent is gone. Those are the orphans.
#
# WHAT IT WILL NOT TOUCH
#   No package is removed and no binary renamed. netcfgd *runs* wpa_supplicant,
#   dhcpcd, hostapd, pppd, openvpn, udhcpc, odhcp6c and resolvconf -- they are
#   tools it delegates to, not rivals. And the NetworkManager package stays
#   whatever is selected, because desktop wireless applets depend on it and
#   they work against netcfgd through `netcfgd-nm`, which serves NM's own bus
#   name. What cannot run is the NM *daemon*: two processes cannot own one bus
#   name.
#
#   Anything whose command line mentions /run/netcfgd/ is netcfgd's own and is
#   never signalled, and neither is a process in another network namespace --
#   a container's daemons are visible in /proc and are somebody else's
#   business (0167).
#
# POSIX sh: this runs on Debian, Alpine and OpenWrt alike.
set -eu

me=${0##*/}

# **The administrative directories, appended.** `update-rc.d`, `rc-update` and
# `dpkg-divert`'s neighbours live in /usr/sbin and /sbin, which an ordinary
# user's PATH leaves out -- so `--dry-run` run by a user, which is what the
# postinst tells a person to try, found no `update-rc.d` and previewed a switch
# that stopped connman and never disabled it, where root's run disables it.
# Seen on ml350g6-01 (10.845). Appended, so a PATH somebody set wins.
PATH=$PATH:/usr/sbin:/sbin
export PATH

usage() {
	cat <<USAGE
usage: $me [netcfgd|back|networkmanager|networkd|connman|ifupdown|netifd|none|confirm|reassert]

  netcfgd         stand the others down and run netcfgd  (the default)
  back            stand netcfgd down and run what it replaced, as it was
  networkmanager  stand the others down and run NetworkManager
  networkd        stand the others down and run systemd-networkd
  connman         stand the others down and run ConnMan
  ifupdown        stand the others down and run ifupdown, /etc/network/interfaces
  netifd          stand the others down and run OpenWrt's netifd
  none            unmask everything and start nothing -- what prerm uses
  confirm         keep a switch made with --confirm, inside its window
  reassert        where netcfgd runs the network, stand down again whatever
                  came back -- what a package upgrade and the daemon run

  --dry-run       say what would happen and change nothing
  --wait-online=N wait up to N seconds for a default route (default 30)
  --no-wait       do not wait, and do not check -- the old behaviour
  --keep-up       take the interfaces over as they are, addresses and all,
                  rather than have ifupdown take them down first: for a
                  netcfgd.conf that says what the machine runs now
  --stay          keep netcfgd though the network did not come up; otherwise a
                  machine that was online goes back to what it ran before
  --confirm=N     switch back unless '$me confirm' comes within N
                  seconds: on OpenWrt the old manager stays enabled meanwhile
                  (default 120; 0 makes the switch at once); elsewhere a
                  switch to netcfgd is made, and undone by 'back'
USAGE
}

dry=
# Set by `--stay`, and by what `back` runs, which has nowhere further to go.
stay=
# The interfaces stay as they are, from `--keep-up` or because they have to.
keep_up=
# What selecting netcfgd stood down, one service a line, so that `back` is the
# machine as it was rather than somebody's guess at it: a desktop here ran
# ifupdown and ConnMan both (project.md 10.966). Written as each is disabled,
# and gone once anything but netcfgd is selected.
replaced=/var/lib/netcfgd/replaced
# How long to wait for the selected manager to put a default route on this
# machine before saying whether it worked. Thirty seconds because the two
# measured switches took 12 and, in the failing case, never.
patience=30
target=
# What the persistence pass renamed, so the summary can say so rather than
# claiming nothing was. Empty on every ordinary run.
renamed=
# **On OpenWrt a switch is held until it is confirmed** (project.md 10.874):
# a router has no console, so a manager that brings up nothing is a lockout,
# and 10.746 rejected taking netifd down on install for exactly that reason.
# For this many seconds the old manager is stopped and still enabled and the
# new one started and not yet enabled; `confirm` makes it stick, and without
# it a watcher started here switches back. A reboot inside the window comes up
# on the old manager, since nothing was disabled. Not on the other rc systems,
# whose machines have a console and whose behaviour is unchanged.
window=120
# Set by `--confirm=N`. Elsewhere than OpenWrt a switch to netcfgd is then
# made whole and undone by `back` unless confirmed in time (10.993).
confirm_asked=
# Set while a switch is held: stop and start, but do not disable or enable.
holding=
# Where a held switch is recorded: tmpfs, so a reboot forgets it with the rest.
pending=/var/run/netcfgd-select.pending
for argument in "$@"; do
	case "$argument" in
	--dry-run) dry=yes ;;
	--no-wait) patience=0 ;;
	--stay) stay=yes ;;
	--keep-up) keep_up=yes ;;
	--confirm=*) window=${argument#*=} confirm_asked=yes ;;
	--wait-online=*) patience=${argument#*=} ;;
	-h | --help)
		usage
		exit 0
		;;
	netcfgd | back | networkmanager | networkd | connman | ifupdown | netifd | none | confirm | reassert)
		target=$argument
		;;
	*)
		echo "$me: unknown argument: $argument" >&2
		usage >&2
		exit 2
		;;
	esac
done
[ -n "$target" ] || target=netcfgd

# **`--dry-run` is exempt, and that is not a convenience.** It changes
# nothing, so refusing it without root would leave the one mode an operator
# can use to find out what this would do on their machine available only to
# the account that no longer needs to ask.
if [ -z "$dry" ] && [ "$(id -u)" != 0 ]; then
	echo "$me: this changes which daemon owns the network, so it needs root" >&2
	echo "$me: try '$me --dry-run $target' to see what it would do" >&2
	exit 1
fi

run() {
	if [ -n "$dry" ]; then
		echo "$me: would: $*"
	else
		"$@" >/dev/null 2>&1 || true
	fi
}

say() { echo "$me: $*"; }

# The IPv4 default routes that lead somewhere, one a line.
#
# **Not one by way of an address the machine made up.** A client that got no
# answer takes one from 169.254/16 and, dhcpcd and ConnMan both, a default
# route with it: a switch that had lost the network read that as success and
# stayed (project.md 10.966). dhcpcd writes the address into the route;
# ConnMan does not, so such a route's device is asked.
real_defaults() {
	ip -4 route show default 2>/dev/null | while read -r route; do
		case "$route" in
		*' src 169.254.'*) continue ;;
		*' via '*)
			echo "$route"
			continue
			;;
		esac
		device=$(echo "$route" | sed -n 's/.*dev \([^ ]*\).*/\1/p')
		# A link to one other machine is its own way out, address or no.
		ip -4 -o addr show dev "$device" 2>/dev/null | grep -q 'inet 169\.254\.' || echo "$route"
	done
}

# Is this machine on a network?
#
# **A default route and nothing else.** It is what was missing during the
# outage that produced this check, it is what every manager here exists to
# install, and it is the one fact that does not depend on which manager was
# selected. A global address is not the test: `docker0` has one --
# 172.17.0.1, on this very machine -- so "some interface has a global address"
# is true on a laptop with no network at all, and a check that passes when
# the machine is offline is worse than no check.
machine_is_online() {
	command -v ip >/dev/null 2>&1 || return 0
	real_defaults | grep -q . && return 0
	ip -6 route show default 2>/dev/null | grep -q . && return 0
	return 1
}

# Before anything is stopped: whether there is a network here to lose.
was_online=
if command -v ip >/dev/null 2>&1 && machine_is_online; then
	was_online=yes
fi

# One service netcfgd is about to take the place of. `manager` is one that
# held the network and is started again by `back`; `service` is a tool that is
# only enabled again, since nothing here knows that it ran.
remember() {
	[ "$target" = netcfgd ] && [ -z "$dry" ] || return 0
	mkdir -p "${replaced%/*}" 2>/dev/null || return 0
	grep -qxF -- "$*" "$replaced" 2>/dev/null || echo "$*" >> "$replaced"
}

# Masked, and noted where it was not before: `back` started NetworkManager again
# with wpa_supplicant still masked, and a laptop on wifi had no network with
# everything running (project.md 10.970).
mask() {
	if [ "$(systemctl is-enabled "$1" 2>/dev/null)" != masked ]; then
		remember masked "$1"
	fi
	run systemctl mask "$1"
}

# Whether something is mounted over the network: ifupdown's own list.
network_mounted() {
	awk '$1 ~ "^(/dev/nbd|/dev/nd[a-z]|/dev/etherd/e)" ||
		$3 ~ "^(nfs|nfs4|smbfs|smb3|cifs|ncpfs|coda|ocfs2|gfs|gfs2|ceph|fuse.sshfs)$" { found = 1 }
		END { exit !found }' /proc/mounts 2>/dev/null
}

# Take ifupdown's claim without its taking the network down: its record of
# what it brought up is emptied before its script is asked to stop, so the
# stop finds nothing to undo.
#
# **Not a nicety where a network filesystem is mounted.** Debian's
# `networking` then refuses to stop, with an exit status of 0: the record
# stayed, netcfgd read it as ifupdown still holding the interface and stepped
# aside, and the machine had no manager at all -- on a desktop with its NAS
# mounted, which is where this was found (project.md 10.966).
release_from_ifupdown() {
	[ -n "$dry" ] && return 0
	record=/run/network/ifstate
	[ -s "$record" ] || return 0
	printf 'lo=lo\n' > "$record" || return 0
	for one in "$record".*; do
		if [ -e "$one" ] && [ "$one" != "$record.lo" ]; then rm -f "$one"; fi
	done
}

# What the manager before left, which a check for *a* default route reads as
# success. ifupdown's is left on purpose by `--keep-up`; NetworkManager and
# networkd leave theirs by themselves when they stop -- address, route and
# lease -- so a netcfgd.conf that configured nothing passed, and the machine
# went off the network when that lease ran out (project.md 10.967).
#
# So: where netcfgd runs a DHCP client on a device that had a default route,
# wait for the route that client brings, and take the old one away, and the old
# leased address if it is another. And a default route by a device that
# netcfgd.conf does not name is nobody's. 1 where the network is not netcfgd's.
before_routes=
before_leased=
before_at=0
note_before() {
	before_at=$(date +%s)
	before_routes=$(ip -4 route show default 2>/dev/null | sed 's/ linkdown//; s/ onlink//; s/ *$//')
	before_leased=$(ip -4 -o addr show scope global dynamic 2>/dev/null | awk '{ print $2, $4 }')
	# **The devices netcfgd's own client already holds** (10.1037): its
	# daemon can run before the switch -- `ncfg wifi add` starts it -- and
	# its lease then came before the switch, so the wait below never saw one
	# arrive, called the network not up, and went back (funklapthai,
	# 2026-12-14). Its mark, its report, and the client itself running: the
	# mark outlives the client, and a dhcpcd service's master names itself
	# `[master]`, not the device.
	before_ours=
	for held_mark in /run/netcfgd/dhcpcd/*-4.conf; do
		[ -e "$held_mark" ] || [ -L "$held_mark" ] || continue
		held_device=${held_mark##*/}
		held_device=${held_device%-4.conf}
		[ -e "/run/netcfgd/reported/$held_device" ] || continue
		for held_pid in $(pids_by_comm dhcpcd); do
			if tr '\0' ' ' < "/proc/$held_pid/cmdline" 2>/dev/null |
				grep -q "^dhcpcd: $held_device \[ip4\]"; then
				before_ours="$before_ours $held_device"
				break
			fi
		done
	done
}
is_old_route() { printf '%s\n' "$before_routes" | grep -qxF -- "$1"; }
new_route_on() { # $1 device: the default route there that was not before
	ip -4 route show default dev "$1" 2>/dev/null | sed 's/ linkdown//; s/ onlink//; s/ *$//' |
		while read -r one; do
			# `show dev X` leaves the device out of what it prints.
			whole=$(echo "$one" | sed "s/^\(default\( via [^ ]*\)\?\)/\1 dev $1/")
			is_old_route "$whole" || { echo "$one"; break; }
		done
}
# Whether netcfgd's client has had a lease on it since the switch began: its
# hook writes the report then. Asked where the routes cannot tell, as the one it
# brings may be the old one word for word -- NetworkManager gives a cable the
# metric 100 a laptop's draft does (project.md 10.970).
leased_since() { # $1 device
	at=$(date -r "/run/netcfgd/reported/$1" +%s 2>/dev/null) && [ "$at" -ge "$before_at" ] &&
		ip -4 route show default dev "$1" 2>/dev/null | grep -q .
}
settle() {
	[ "$patience" -gt 0 ] || return 0
	for device in $(echo "$before_routes" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | sort -u); do
		[ -e "/sys/class/net/$device" ] || continue
		# netcfgd starts in the background, so its client may not be there
		# yet; one that never is means a fixed address, or none asked for.
		waited=0
		while [ ! -L "/run/netcfgd/dhcpcd/$device-4.conf" ] && [ "$waited" -lt 8 ]; do
			sleep 1
			waited=$((waited + 1))
		done
		[ -L "/run/netcfgd/dhcpcd/$device-4.conf" ] || continue
		# Held by netcfgd's client before the switch: settled, its lease the
		# one to keep. What the manager before left beside it goes -- a
		# default route that is not netcfgd's, whose client's are `proto dhcp`.
		case " $before_ours " in
		*" $device "*)
			ip -4 route show default 2>/dev/null | sed 's/ linkdown//; s/ onlink//; s/ *$//' |
				grep " dev $device\( \|$\)" | grep -v ' proto dhcp' | while read -r old; do
				is_old_route "$old" || continue
				case "$old" in *' proto '*) ;; *) old="$old proto boot" ;; esac
				case "$old" in *' metric '*) ;; *) old="$old metric 0" ;; esac
				# shellcheck disable=SC2086 # the route's own words, one by one.
				run ip -4 route del $old
			done
			continue
			;;
		esac
		# **Only while the configuration names it.** The client's mark outlives
		# the client, so one from a configuration tried before was waited on
		# for a lease nobody asked for, and a good switch went back. The list
		# of what is named may be that one's too, until netcfgd has read the
		# new configuration: so it is looked at every time, and believed the
		# second, since it is emptied before it is written.
		waited=0 unnamed=0
		while [ -z "$(new_route_on "$device")" ]; do
			if leased_since "$device"; then
				# The route follows the report, where it is another.
				sleep 1
				break
			fi
			if [ -e "/run/netcfgd/desired/$device.json" ]; then
				unnamed=0
			else
				unnamed=$((unnamed + 1))
				[ "$unnamed" -lt 2 ] || continue 2
			fi
			if [ "$waited" -ge "$patience" ]; then
				say "netcfgd's DHCP client got no lease on $device in ${patience}s"
				return 1
			fi
			sleep 1
			waited=$((waited + 1))
		done
		[ -n "$(new_route_on "$device")" ] || continue
		source=$(new_route_on "$device" | sed -n 's/.* src \([^ ]*\).*/\1/p')
		# **Only one that is still there, and named whole.** `ip route del`
		# takes the first route that has what it is told, so the old client's
		# bare `default via X dev Y`, gone already with the client, took
		# netcfgd's new one instead.
		ip -4 route show default 2>/dev/null | sed 's/ linkdown//; s/ onlink//; s/ *$//' |
			grep " dev $device\( \|$\)" | while read -r old; do
			is_old_route "$old" || continue
			case "$old" in *' proto '*) ;; *) old="$old proto boot" ;; esac
			case "$old" in *' metric '*) ;; *) old="$old metric 0" ;; esac
			# shellcheck disable=SC2086 # the route's own words, one by one.
			run ip -4 route del $old
		done
		printf '%s\n' "$before_leased" | while read -r on cidr; do
			if [ "$on" = "$device" ] && [ -n "$source" ] && [ "${cidr%/*}" != "$source" ]; then
				run ip addr del "$cidr" dev "$device"
			fi
		done
	done
	for device in $(real_defaults | sed -n 's/.* dev \([^ ]*\).*/\1/p' | sort -u); do
		[ -e "/run/netcfgd/desired/$device.json" ] && return 0
		stray=$device
	done
	if [ -n "${stray:-}" ]; then
		say "the default route is by $stray, which the configuration does not name: it is"
		say "  what ran before left there, and goes when its lease does"
		return 1
	fi
	return 0
}

# The fixed addresses the configuration has and the machine had already are
# netcfgd's from here: marked as it marks its own (`IFA_PROTO` 110). Without
# it they stay somebody else's, which netcfgd never removes, and an address
# changed in netcfgd.conf kept the old one beside it until the next boot
# (project.md 10.966). An `ip` too old to set the mark leaves them so.
claim_addresses() {
	waited=0
	while [ ! -d /run/netcfgd/desired ] && [ "$waited" -lt 8 ]; do
		sleep 1
		waited=$((waited + 1))
	done
	for file in /run/netcfgd/desired/*.json; do
		[ -e "$file" ] || continue
		device=${file##*/}
		device=${device%.json}
		for cidr in $(ip -o addr show dev "$device" scope global permanent 2>/dev/null |
			awk '{ print $4 }'); do
			if grep -qF "\"$cidr\"" "$file"; then
				run ip addr replace "$cidr" dev "$device" proto 110
			fi
		done
	done
}

# Say whether selecting a manager actually worked, rather than assuming it.
#
# **This script used to end by announcing success unconditionally.** It printed
# "<manager> is now this machine's network daemon" the moment the last
# `systemctl start` returned -- which is true about the unit and says nothing
# about the network. Measured twice on the reporting machine: selecting netcfgd
# printed that line 12 seconds before the lease arrived, and selecting
# NetworkManager printed it while the machine went on to spend **13 minutes
# with no default route**, until a person ran `nmtui` by hand.
#
# The cause there was NetworkManager's own: the wifi profile carried
# `psk-flags=1`, which means the passphrase is agent-owned rather than stored,
# so NM asked for a secret agent, found none outside a desktop session, and
# gave up -- `no secrets: No agents were available for this request`. Nothing
# netcfgd did, and entirely invisible, because the thing that had just
# rearranged the machine's networking said it had succeeded.
#
# So wait, bounded, and report what is true. Waiting is not the same as
# starting `<manager>-wait-online.service`, which 0190 declined to do and still
# declines: that unit gates `network-online.target` for the *next* boot and
# blocking on it here would hold the script open with no deadline of its own.
confirm_online() {
	manager=$1
	[ -n "$dry" ] && return 0
	[ "$patience" -gt 0 ] || return 0
	waited=0
	while [ "$waited" -lt "$patience" ]; do
		machine_is_online && return 0
		sleep 1
		waited=$((waited + 1))
	done
	machine_is_online && return 0

	primary=$(unit_of "$manager" | cut -d' ' -f1)
	if [ "$manager" = back ]; then
		primary=$(sed -n 's/^manager //p' "$replaced" | head -n 1)
		manager="what ran before"
	fi
	say "$manager was selected, but this machine has no default route ${patience}s later"
	if [ -d /run/systemd/system ]; then
		say "  $primary is $(systemctl is-active "$primary" 2>/dev/null || echo unknown)"
		say "  journalctl -u $primary -n 50   says what it is waiting for"
	fi
	# Named because it is the one that produced no message anywhere and cost
	# this machine 13 minutes. A manager that is running and has configured
	# nothing is nearly always waiting for something it cannot ask for.
	case "$manager" in
	networkmanager)
		say "  if that says 'No agents were available', the wifi passphrase is"
		say "  agent-owned (psk-flags=1 in the profile) and NetworkManager cannot"
		say "  read it without a desktop session. nmtui will supply it once."
		;;
	esac
	return 1
}

# ---------------------------------------------------------------------------
# The managers, and what each leaves behind.
#
# One case arm rather than four parallel lists: three facts about one daemon
# belong together, and a list that has to be edited in three places is how the
# fourth entry ends up with two of them.
# ---------------------------------------------------------------------------
# **Managers compete for interfaces. Tools are what a manager drives.**
# Conflating the two is the defect this file shipped with, and it broke a
# machine: `wpa_supplicant.service` was in one list with the managers, so
# selecting *anything* masked it -- and NetworkManager does not talk to radios
# itself, it drives wpa_supplicant over D-Bus. NM came up, showed the device
# and found no networks. Selecting `networkmanager` broke NetworkManager.
#
# netcfgd was unaffected, which is exactly why the mistake was invisible from
# here: it spawns the wpa_supplicant *binary* directly with its own
# `-P /run/netcfgd/supplicant/<iface>.pid` and never wants the service. So the
# machine ended with no daemon able to use the radio, which is 0145's outcome
# reached by a new route.
#
# Only these compete for interfaces, and only these are ever masked.
# netifd ahead of ifupdown, whose sweep takes every udhcpc not netcfgd's: on a
# router that would be netifd's own DHCP client, killed while netifd still runs
# and restarts it. Stopped first, netifd takes its children with it.
managers='netcfgd netifd networkmanager networkd connman ifupdown wicd'

# A radio is held exclusively by whoever has it, so at most one of these may
# run -- but which one is a property of the *selected manager*, not something
# to be stood down uniformly.
radios='supplicant iwd'

# Services a manager may need. Stopped when the selected manager does not want
# them. Masked only where `revived_over_dbus` says a stop cannot hold, because
# masking is what makes a machine unrecoverable without root and knowledge.
tools='dhcpcd modemmanager resolved'

# **Stopping and disabling these does not keep them down.** Each ships a
# `/usr/share/dbus-1/system-services/*.service` naming `SystemdService=`, so
# any client asking for the bus name starts the unit again -- `disable` governs
# boot, not activation, and there is no socket unit on Debian to disable
# either.
#
# That matters here and nowhere else because `netcfgd-exclusive.conf` conflicts
# with both, and **`Conflicts=` is symmetric**: systemd resolves it by stopping
# whichever unit was already up. Verified with two throwaway units -- starting
# the one that declares nothing stopped the one that declared the conflict. So
# on a machine running netcfgd, a desktop applet asking for
# `fi.w1.wpa_supplicant1` does not merely start a rival supplicant, it stops
# netcfgd. Measured: netcfgd started at 14:09:33 and was gone at 14:09:46, when
# NetworkManager came up and asked for the supplicant. The stop is clean, so
# `Restart=on-failure` does not bring it back.
#
# **This is not 10.56's mistake returning, and the difference is which
# selection masks.** That fault masked `wpa_supplicant.service` on *every*
# selection, including `networkmanager` -- which drives the supplicant over
# D-Bus and cannot scan without it. Masking happens only in `stand_aside`,
# which is reached only for a service the selected manager does **not** need;
# `needs_of networkmanager` names both of these, so both go through
# `ensure_service` instead and are unmasked, enabled and started. The invariant
# that broke that machine is asserted three ways in `tests/live/select.sh` and
# still holds.
#
# **systemd-resolved is deliberately absent though it is D-Bus activatable
# too.** It contends for no device -- it is a resolver, orthogonal to which
# daemon configures interfaces -- so netcfgd does not conflict with it, nothing
# revives it *at netcfgd's expense*, and masking it would break
# `dns_mode = "resolved"`, the arrangement 0007 recommends. Asserted by
# `tests/live/select.sh`: no selection masks it.
revived_over_dbus='supplicant modemmanager'

# What each manager needs running. netcfgd needs nothing here, and that is not
# an oversight -- it starts wpa_supplicant, dhcpcd and the rest as *binaries*
# with its own markers (0140), so a system service instance is a rival to it
# rather than a dependency.
#
# systemd-resolved is in nobody's list. It is a DNS resolver and orthogonal to
# which daemon configures interfaces; netcfgd only contends with it under
# `dns_mode = "write_resolv_conf"`, which is what `netcfgd-exclusive.conf`
# and 0165's sweep are for. Standing it down here would break a netcfgd
# configured with `dns_mode = "resolved"` -- the arrangement 0007 recommends.
needs_of() {
	case "$1" in
	networkmanager) echo 'supplicant modemmanager' ;;
	networkd) echo 'supplicant' ;;
	connman) echo 'supplicant' ;;
	ifupdown) echo 'supplicant dhcpcd' ;;
	wicd) echo 'supplicant' ;;
	netcfgd) echo '' ;;
	*) echo '' ;;
	esac
}

# **netplan is deliberately not in that list, and is warned about instead.**
# It is not a daemon and cannot be selected or stood down: it is a generator
# that renders /etc/netplan/*.yaml into systemd-networkd or NetworkManager
# configuration at boot. Masking those two is what stops them running, and
# this script does that -- but the yaml stays, so anybody who later unmasks
# them gets netplan's idea of the network back rather than a clean machine.
# Removing somebody's declarative configuration is not this script's business,
# so it says so and leaves it.

# More than one unit per manager where more than one can start it. **A masked
# service that a socket can still activate is not stood down** -- systemd
# starts the service when the socket is hit, and `systemctl mask` on the
# service alone leaves that door open. Same for the `-wait-online` units,
# which pull their daemon in as a dependency at boot.
unit_of() {
	case "$1" in
	# **`netcfgd-nm.service` belongs here and was missing**, which is the
	# whole of a bug that read as "wifi works occasionally". The shim serves
	# NetworkManager's own bus name, so it carries `Conflicts=NM.service` and
	# `Requires=netcfgd.service` -- and this function was the only thing that
	# could stand it down. It never did, so `netcfgd_select.sh networkmanager`
	# stopped and masked netcfgd and left its shim enabled: at the next boot
	# multi-user.target pulled the shim in, its `Conflicts=` stopped the
	# NetworkManager that had just been selected, and its `Requires=` asked
	# for the daemon this script had masked. The machine came up with no
	# manager at all, and which of the three won was a race.
	#
	# Second in the list on purpose. `bring_up` unmasks every unit and starts
	# only the first, so selecting netcfgd unmasks the shim without enabling
	# it -- which is what `debian/rules` already decided with
	# `dh_installsystemd --no-enable --no-start`. Standing it down is a bug
	# fix; starting it is a policy this script does not get to make.
	#
	# **`netcfgd-modem-at@.service` is a template and is last.** Last because
	# `bring_up` enables and starts only the first name, and a modem helper is
	# not something selecting netcfgd should switch on -- which interface a
	# module presents is the operator's to say, and 0044 keeps netcfgd out of
	# starting helpers at all. Present because standing netcfgd down has to
	# stop it: it drives a modem over AT, and leaving it running while
	# ModemManager takes the same module over is two masters on one device,
	# which is the failure this whole script exists to prevent.
	netcfgd) echo 'netcfgd.service netcfgd-wait-online.service netcfgd-nm.service netcfgd-modem-at@.service' ;;
	networkmanager) echo 'NetworkManager.service NetworkManager-wait-online.service NetworkManager-dispatcher.service' ;;
	networkd) echo 'systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service' ;;
	connman) echo 'connman.service connman-wait-online.service' ;;
	modemmanager) echo ModemManager.service ;;
	resolved) echo systemd-resolved.service ;;
	supplicant) echo 'wpa_supplicant.service wpa_supplicant.socket' ;;
	iwd) echo 'iwd.service iwd.socket' ;;
	dhcpcd) echo 'dhcpcd.service dhcpcd5.service' ;;
	ifupdown) echo networking.service ;;
	wicd) echo wicd.service ;;
	# None: netifd is OpenWrt's and runs under procd, which `script_of` covers.
	netifd) echo '' ;;
	esac
}

# The same, for a machine with no systemd: the scripts in /etc/init.d, which
# sysvinit and OpenRC both read. **The names are the distributions', not this
# script's**, and they were assumed equal until ml350g6-01 -- Devuan, sysvinit
# -- was checked against it (10.842): `stand_down ifupdown` looked for
# /etc/init.d/ifupdown where Debian's is `networking`, and NetworkManager's is
# `network-manager` on Debian, `networkmanager` on Alpine and `NetworkManager`
# on Gentoo. Every candidate is listed and whichever exists is acted on.
#
# The radios have none to list: Debian's wpasupplicant and iwd ship no init
# script, and are started over D-Bus or by the manager that wants them.
# `netcfgd-nm` is second for `bring_up`'s reason in `unit_of`: standing netcfgd
# down stops it, and selecting netcfgd does not switch it on.
script_of() {
	case "$1" in
	netcfgd) echo 'netcfgd netcfgd-nm netcfgd-wait-online' ;;
	networkmanager) echo 'network-manager networkmanager NetworkManager' ;;
	connman) echo connman ;;
	ifupdown) echo networking ;;
	wicd) echo wicd ;;
	# OpenWrt's: netifd runs as the `network` service under procd.
	netifd) echo network ;;
	dhcpcd) echo dhcpcd ;;
	modemmanager) echo 'modemmanager ModemManager' ;;
	esac
}

# Whether OpenRC is what runs the services, rather than whether it is installed.
# **Installed is not running**: Debian and Devuan package OpenRC beside
# sysv-rc, so `rc-update` can be on a machine whose boot reads /etc/rc?.d and
# never /etc/runlevels -- and the reverse, ml350g6-01, runs sysvinit as pid 1
# with OpenRC's /etc/init.d/rc wrapper, so /etc/rc?.d there is what nothing
# reads (10.845). OpenRC writes /run/openrc when it runs.
openrc_runs() {
	[ -d /run/openrc ] && command -v rc-update >/dev/null 2>&1
}

# **procd's `stop` returns before the process has gone**: it signals and moves
# on. Measured on OpenWrt 25.12 (10.874): netifd still ran when the switcher
# went on to start netcfgd, which reads a live netifd as holding its
# interfaces. So wait, up to ten seconds, until procd lists the service as
# not running.
procd_wait_stopped() {
	[ -n "$dry" ] && return 0
	waited=0
	while [ "$waited" -lt 10 ] &&
		ubus call service list "{\"name\":\"$1\"}" 2>/dev/null | grep -q '"running": true'; do
		sleep 1
		waited=$((waited + 1))
	done
	return 0
}

# Whether procd runs the services: OpenWrt's init scripts source
# /etc/rc.common and answer `enable`, `disable` and `enabled` themselves, and
# there is no update-rc.d. Asked after systemd, which never has rc.common.
procd_runs() {
	[ ! -d /run/systemd/system ] && [ -f /etc/rc.common ] && command -v ubus >/dev/null 2>&1
}

# Whether a script starts at boot, asked of whichever of the three runs it.
sysv_enabled() {
	if procd_runs; then
		"/etc/init.d/$1" enabled 2>/dev/null
	elif openrc_runs; then
		rc-update show -v 2>/dev/null | grep -q "^ *$1 | *[a-z]"
	else
		for link in /etc/rc[S2345].d/S[0-9][0-9]"$1"; do
			[ -e "$link" ] && return 0
		done
		return 1
	fi
}

# Stopped, and kept from starting at the next boot. **The stop alone was all
# this did on sysvinit**, so the manager came back at the next boot beside
# netcfgd -- while the postinst said it had been disabled. `update-rc.d
# disable` is sysvinit's `systemctl disable`: it turns the start links into
# stop links and leaves the script, so `sysv_up` can undo it. There is no
# mask; a disabled script that something starts by hand runs.
sysv_down() {
	for script in $(script_of "$1"); do
		[ -x "/etc/init.d/$script" ] || continue
		if [ "$1" != netcfgd ] && sysv_enabled "$script"; then
			remember "${2:-service}" "$script"
		fi
		if procd_runs; then
			run "/etc/init.d/$script" stop
			[ -n "$holding" ] || run "/etc/init.d/$script" disable
			procd_wait_stopped "$script"
		elif openrc_runs; then
			run rc-service "$script" stop
			# **Out of every runlevel it is in, not only `default`.**
			# Debian's `networking` says `Default-Start: S`, so OpenRC puts
			# it in `boot`: deleting it from `default` failed, left it
			# enabled, and on ml350's shape ifupdown would have come back
			# at the next boot beside netcfgd (`make hull-takeover-openrc`,
			# project.md 10.886).
			for level in $(rc-update show -v 2>/dev/null |
				sed -n "s/^ *$script | *//p"); do
				run rc-update del "$script" "$level"
			done
		else
			run "/etc/init.d/$script" stop
			if command -v update-rc.d >/dev/null 2>&1; then
				run update-rc.d "$script" disable
			fi
		fi
	done
}

# The OpenRC runlevel an LSB script belongs in: `boot` for one that says
# `Default-Start: S`, as Devuan's OpenRC put ifupdown's `networking`, and
# `default` otherwise. netcfgd starts in rcS where `networking` did (10.890),
# and in `default` it came up after everything in `boot` already wanted the
# network.
#
# **`sysinit` where the machine keeps its rcS scripts there**, as ml350g6-01
# does: `networking` and mountnfs.sh are both in it, so `boot` is after the
# place netcfgd takes (10.966).
openrc_level_of() {
	case "$(sed -n 's/^# Default-Start: *//p' "/etc/init.d/$1" 2>/dev/null | head -n 1)" in
	S | S\ *)
		if rc-update show -v 2>/dev/null | grep -q '^ *mountall\.sh |.*sysinit'; then
			echo sysinit
		else
			echo boot
		fi
		;;
	*) echo default ;;
	esac
}

# Started, and started at the next boot -- the first script that exists only,
# as `bring_up` starts only the first unit. `defaults` makes the links where
# the package made none, which this tree's deb does not (debian/rules keeps
# dh_installinit out); `enable` undoes an earlier `sysv_down`.
sysv_up() {
	for script in $(script_of "$1"); do
		[ -x "/etc/init.d/$script" ] || continue
		if procd_runs; then
			[ -n "$holding" ] || run "/etc/init.d/$script" enable
			run "/etc/init.d/$script" start
		elif openrc_runs; then
			run rc-update add "$script" "$(openrc_level_of "$script")"
			run rc-service "$script" start
		else
			if command -v update-rc.d >/dev/null 2>&1; then
				run update-rc.d "$script" defaults
				run update-rc.d "$script" enable
			fi
			run "/etc/init.d/$script" start
		fi
		[ "$1" = netcfgd ] && sysv_enable_only netcfgd-wait-online
		return 0
	done
}

# Enabled for the next boot and not started, as `bring_up` treats
# netcfgd-wait-online.service: started here it would block the switch until
# the network is up, and what it mounts at boot is mounted already.
sysv_enable_only() {
	[ -x "/etc/init.d/$1" ] || return 0
	if procd_runs; then
		return 0
	elif openrc_runs; then
		run rc-update add "$1" "$(openrc_level_of "$1")"
	elif command -v update-rc.d >/dev/null 2>&1; then
		run update-rc.d "$1" defaults
		run update-rc.d "$1" enable
	fi
}

# The per-interface files a stopped daemon leaves claiming interfaces it no
# longer manages. Empty for the daemons that leave none.
claims_of() {
	case "$1" in
	networkmanager) echo /run/NetworkManager/devices ;;
	networkd) echo /run/systemd/netif/links ;;
	# **ifupdown's /run/network/ifstate is deliberately NOT here**, and the
	# first draft had it. It is not a stale claim, it is ifupdown's live
	# record of which interfaces it brought up -- and netcfgd never reads it,
	# so removing it buys netcfgd nothing and costs ifupdown the ability to
	# bring those interfaces down again. Caught by running `--dry-run` on the
	# development machine, where it proposed deleting the entries for eth0,
	# ib0 and lo.
	#
	# The two above are here for the opposite reason: netcfgd *does* read
	# them, and 0145 is what happens when it believes a stopped daemon still
	# holds every interface.
	*) echo '' ;;
	esac
}

# Pids whose `comm` is exactly NAME, read from `/proc` rather than asked of
# `pgrep`.
#
# **`pgrep -x` is procps', and busybox's `-x` is a different thing.** Measured
# on Alpine 2026-10-23 with busybox 1.37: against a process whose `comm` is
# `wpa_supplicant`, `pgrep -x wpa_supplicant` matches nothing while bare
# `pgrep wpa_supplicant` matches it -- so every sweep below found nothing on a
# musl machine and this script reported having looked. netcfgd's audience is
# precisely the machines with no systemd, which are frequently the machines
# with busybox, so the dependency goes rather than being special-cased.
#
# `/proc/<pid>/comm` is what `-x` was asking for, it needs no package, and the
# kernel's 15-character truncation applies to both equally -- which the lists
# in `children_of` already account for.
pids_by_comm() {
	for sweep_entry in /proc/[0-9]*; do
		# stderr first: redirections apply left to right, so `< f 2>/dev/null`
		# reported every process that exited during the walk -- dozens a run
		# on a loaded machine -- before the silencing applied.
		read -r sweep_comm 2>/dev/null < "$sweep_entry/comm" || continue
		[ "$sweep_comm" = "$1" ] || continue
		printf '%s\n' "${sweep_entry#/proc/}"
	done
}

# Programs a manager starts and does not stop. `comm` names, which the kernel
# truncates to 15 characters -- a name one character too long never matches
# and the sweep would report nothing while looking as though it had looked.
children_of() {
	case "$1" in
	# **netcfgd's own, and their absence here was a bug with three names.**
	# netcfgd starts every one of these as a *binary* with a `/run/netcfgd/`
	# marker (0140) and `KillMode=process` deliberately leaves them running
	# when the service stops (0134, 0142) -- so stopping netcfgd is precisely
	# the case where something else has to sweep them, and this arm was
	# missing, so `stand_down netcfgd` swept nothing at all. Reported after a
	# switch to `none`: "I STILL had to kill orphaned dhcpcd and
	# wpa_supplicant."
	#
	# `comm` names, so all of these must be 15 characters or fewer -- the
	# kernel truncates, and a name one character too long never matches while
	# the sweep looks as though it had looked. `wpa_supplicant` is 14.
	#
	# **`dhcpcd` is deliberately in none of these lists**, and it used to be in
	# three. This sweep decides ownership from the `/run/netcfgd/` marker in a
	# process's argv, and dhcpcd calls `setproctitle`: its command line reads
	# `dhcpcd: wlp0s20f3 [ip4]`, with the marker gone and, for the BOOTP proxy,
	# the interface gone too. So the test cannot answer for it, and a test that
	# cannot answer does not abstain -- it returns "not netcfgd's", which made
	# `netcfgd_select.sh netcfgd` propose killing the client netcfgd had just
	# started, five processes at a time, as NetworkManager's leftover. Caught by
	# `--dry-run` on a machine that was already running netcfgd.
	#
	# It is stopped by `stop_netcfgd_dhcpcd` instead, from netcfgd's own
	# bookkeeping and with dhcpcd's own verb. Another manager's dhcpcd goes down
	# with that manager's service, which is `unit_of dhcpcd` and `stand_aside`.
	netcfgd) echo 'wpa_supplicant dhclient udhcpc odhcp6c hostapd freeradius pppd openvpn' ;;
	networkmanager) echo 'wpa_supplicant dhclient iwd' ;;
	networkd) echo 'wpa_supplicant' ;;
	connman) echo 'wpa_supplicant dhclient' ;;
	modemmanager) echo 'mbim-proxy qmi-proxy' ;;
	ifupdown) echo 'dhclient wpa_supplicant udhcpc' ;;
	wicd) echo 'wpa_supplicant dhclient' ;;
	iwd) echo '' ;;
	dhcpcd) echo '' ;;
	*) echo '' ;;
	esac
}

# **Not stood down, deliberately, and this list is as load-bearing as the one
# above.** netcfgd delegates to these: standing them down would break netcfgd
# rather than its rivals. dnsmasq and unbound are DNS backends decision 0007
# offers as modes, so a machine on `dns_mode = "dnsmasq"` needs that daemon
# running; resolvconf and openresolv are the same one layer down. The rest are
# programs netcfgd starts itself, which is why they never appear in
# `unit_of` -- netcfgd runs the binary, not the service.
#
#     dnsmasq unbound resolvconf openresolv
#     hostapd freeradius pppd openvpn udhcpc odhcp6c
#
# wpa_supplicant and dhcpcd are the two that appear in both worlds: the
# *service* is a rival that another manager drives, and the *binary* is a tool
# netcfgd starts with its own marker. Standing the service down never costs
# netcfgd its own, which is what `is_netcfgds` below is for.

# ---------------------------------------------------------------------------
# The last resort: renaming a binary that will not stay down.
#
# **Only reached when standing the service down and killing the process was
# not enough** -- masked, signalled, and still there. On a machine where that
# never happens, nothing here ever runs, which is the intent.
#
# **`dpkg-divert`, not `mv`.** A plain rename is undone by the next upgrade of
# the package that owns the file, and `dpkg --verify` reports it as damage; it
# would look like it worked and quietly stop. A diversion is a rename dpkg
# knows about, survives upgrades, and is removed by one command -- which is
# what makes `none` able to put the machine back.
#
# **The list is short because almost nothing may be renamed**, and that is a
# consequence of what netcfgd is rather than caution. netcfgd *runs*
# wpa_supplicant, dhcpcd, hostapd, pppd, openvpn, udhcpc, odhcp6c and
# resolvconf; dnsmasq and unbound are DNS backends 0007 offers as modes; and
# NetworkManager's package has to stay because desktop applets depend on it
# and reach netcfgd through netcfgd-nm. Diverting any of those breaks netcfgd
# or the desktop rather than a competitor.
#
# What is left is a daemon netcfgd never invokes and nothing here depends on:
#
#     connmand   connman's daemon
#     dhclient   isc-dhcp-client's, started by NetworkManager and ifupdown.
#                netcfgd uses dhcpcd or udhcpc and never this.
divertible_path() {
	case "$1" in
	connmand) echo /usr/sbin/connmand ;;
	dhclient) echo /usr/sbin/dhclient ;;
	*) echo '' ;;
	esac
}
divertible='connmand dhclient'

# Where a diverted binary goes. Named for netcfgd so that `dpkg-divert --list`
# says who did it and why, which is the only trace an operator has to follow.
diverted_name() { echo "$1.netcfgd-disabled"; }

divert() {
	program=$1
	path=$(divertible_path "$program")
	[ -n "$path" ] || return 0
	[ -e "$path" ] || return 0
	if ! command -v dpkg-divert >/dev/null 2>&1; then
		say "$program will not stay down and there is no dpkg-divert here"
		say "  a plain rename would be undone by the next package upgrade,"
		say "  so nothing was renamed. Remove or mask $program by hand."
		return 0
	fi
	if dpkg-divert --list "$path" 2>/dev/null | grep -q .; then
		say "$path is already diverted"
		return 0
	fi
	say "renaming $path -- it stayed up through a stop, a mask and a signal"
	run dpkg-divert --add --rename --divert "$(diverted_name "$path")" "$path"
	renamed="$renamed $path"
}

undivert() {
	command -v dpkg-divert >/dev/null 2>&1 || return 0
	for program in $divertible; do
		path=$(divertible_path "$program")
		[ -n "$path" ] || continue
		# Only netcfgd's own diversions. Another package's -- and this machine
		# has several, from synaptic to util-linux -- is not ours to undo.
		if dpkg-divert --list "$path" 2>/dev/null | grep -q "netcfgd-disabled"; then
			say "restoring $path"
			run dpkg-divert --remove --rename "$path"
		fi
	done
}

# ---------------------------------------------------------------------------
# Is this process ours, or somebody else's world?
# ---------------------------------------------------------------------------

# netcfgd names every backend it starts with a path under /run/netcfgd/, and
# the process carries it in its own argv for as long as it lives (0140). That
# is what tells netcfgd's wpa_supplicant from NetworkManager's, and it is the
# difference between standing a rival down and killing netcfgd's own radio.
is_netcfgds() {
	tr '\0' '\n' < "/proc/$1/cmdline" 2>/dev/null | grep -q '/run/netcfgd/'
}

# A process in another network namespace cannot be configuring this machine's
# interfaces (0167). Fails closed: an unreadable link means "not ours to
# signal", because the cost of guessing wrong is killing something outside the
# world this script is arranging.
in_our_netns() {
	ours=$(readlink /proc/self/ns/net 2>/dev/null) || return 1
	theirs=$(readlink "/proc/$1/ns/net" 2>/dev/null) || return 1
	[ "$ours" = "$theirs" ]
}

# ---------------------------------------------------------------------------

# The dhcpcd clients netcfgd started, named by its own bookkeeping.
#
# **dhcpcd is the one backend `sweep_children` structurally cannot find.** Every
# other one carries `/run/netcfgd/...` in its argv for as long as it lives
# (0140), which is what `is_netcfgds` reads. dhcpcd calls `setproctitle` and
# destroys argv outright -- it reads `dhcpcd: wlp0s20f3 [ip4]` -- so the marker
# is gone and the sweep skips it. That is why "I STILL had to kill orphaned
# dhcpcd" survived the sweep being fixed: the fix worked for the supplicant and
# could never work for this.
#
# netcfgd's own answer is the same one (0143): it does not look at argv either,
# it asks dhcpcd over its control socket which `-f` it recites. The shell
# equivalent is the file that `-f` names -- netcfgd creates
# `/run/netcfgd/dhcpcd/<iface>-<family>.conf` for every client it starts, so the
# directory listing *is* the list of clients, and a dhcpcd somebody else started
# has no entry there.
#
# **Read before anything is stopped.** `RuntimeDirectoryPreserve=restart` means
# a real stop of netcfgd.service deletes `/run/netcfgd` and takes these markers
# with it -- measured, the orphan then logs `read_config: ... No such file or
# directory` and re-solicits a *second* lease, which is where the machine got
# two addresses. So the caller captures this at the top and passes it down.
netcfgd_dhcpcd_clients() {
	for marker in /run/netcfgd/dhcpcd/*.conf; do
		[ -e "$marker" ] || continue
		base=${marker##*/}
		printf '%s ' "${base%.conf}"
	done
}

# Stop them with dhcpcd's own verb, not a signal.
#
# `dhcpcd -4 -k <iface>` takes the client and its privilege-separated children
# together; signalling the pid leaves the proxies behind, which is what left
# five processes after a kill that looked like it had worked. The family flag is
# not decoration: a client started with `-4` writes `<iface>-4.pid`, and a bare
# `dhcpcd -k <iface>` looks for `<iface>.pid`, finds nothing and exits 1 (0070).
stop_netcfgd_dhcpcd() {
	[ -n "$1" ] || return 0
	command -v dhcpcd >/dev/null 2>&1 || return 0
	for client in $1; do
		client_iface=${client%-*}
		client_family=${client##*-}
		case "$client_family" in
		4 | 6) ;;
		*) continue ;;
		esac
		say "stopping the dhcpcd netcfgd started on $client_iface (-$client_family)"
		run dhcpcd "-$client_family" -k "$client_iface"
	done
}

# The processes a manager started and did not stop.
#
# **Whose they are decides it, in both directions.** `is_netcfgds` reads the
# `/run/netcfgd/` marker the process carries in its own argv (0140), and the
# test is not "skip netcfgd's" -- it is "take the ones belonging to the manager
# being stood down". Standing down NetworkManager must not kill netcfgd's
# supplicant, and standing down *netcfgd* must kill exactly that one and leave
# NetworkManager's alone. The old form skipped netcfgd's unconditionally, which
# is correct for every manager except the one whose orphans anybody actually
# needed swept.
# Whether a manager is on this machine at all: one of its init scripts, or
# one of its systemd units in a unit directory. **What a sweep credits a
# leftover to.** A dhclient is a child NetworkManager and ifupdown both
# start, and the sweep walks NetworkManager first -- so on a Devuan server
# with no NetworkManager the dhclient ifupdown started was reported "left
# behind by networkmanager" (project.md 10.884). Only the sentence changes:
# what is swept stays as it was, since a supplicant a system service started
# is a rival whoever is named.
manager_installed() {
	for script in $(script_of "$1"); do
		[ -x "/etc/init.d/$script" ] && return 0
	done
	for unit in $(unit_of "$1"); do
		for dir in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
			[ -e "$dir/$unit" ] && return 0
		done
	done
	return 1
}

sweep_children() {
	manager=$1
	# dhcpcd first, by netcfgd's bookkeeping rather than by argv -- see
	# `stop_netcfgd_dhcpcd`. The argv sweep below still runs and still finds
	# nothing for it, which is correct and cheap: a dhcpcd this did somehow
	# match would be one that had not yet rewritten its own command line.
	if [ "$manager" = netcfgd ]; then
		stop_netcfgd_dhcpcd "${netcfgd_clients:-}"
	fi
	for program in $(children_of "$manager"); do
		for pid in $(pids_by_comm "$program"); do
			# Written as one comparison rather than two `&&`/`||` guards.
			# Under `set -eu` a trailing `[ ... ] && continue` returns 1 when
			# the test is false, and if it ever becomes the last command in
			# this loop body it aborts the script -- which is how the mask
			# guard in `stand_aside` was caught. This form cannot acquire that
			# property by being reordered.
			# **`sweep_` prefixes, because POSIX sh has no locals and the
			# obvious names are taken.** The first version of this used
			# `target`, which is the script-wide variable holding the selected
			# manager -- so the managers loop clobbered it on its first
			# `stand_down`, `needs_of "$target"` was then `needs_of no`,
			# nothing was wanted, and `netcfgd_select.sh networkmanager` masked
			# the supplicant. That is 0169's machine-breaking fault restored by
			# a variable name. Caught by `tests/live/select.sh`, which asserts
			# that selection does not mask it.
			sweep_mine=no
			if is_netcfgds "$pid"; then
				sweep_mine=yes
			fi
			sweep_wanted=no
			if [ "$manager" = netcfgd ]; then
				sweep_wanted=yes
			fi
			# Sweep a process only when it belongs to the manager standing
			# down: netcfgd's own when that is netcfgd, somebody else's
			# otherwise.
			if [ "$sweep_mine" != "$sweep_wanted" ]; then
				continue
			fi
			if ! in_our_netns "$pid"; then
				continue
			fi
			if [ "$manager" = netcfgd ] || manager_installed "$manager"; then
				say "terminating $program (pid $pid) left behind by $manager"
			else
				say "terminating $program (pid $pid), left behind by whichever manager started it"
			fi
			run kill "$pid"
		done
	done
}

# **ConnMan takes its links down as it exits**, and the names with them
# (project.md 10.993). Stopped the ordinary way, its ethernet plugin sets each
# device it holds down on the way out: on ml350's shape the desktop was off its
# network for 6 s in the middle of a `--keep-up` switch, and its resolv.conf
# pointed at ConnMan's proxy on 127.0.0.1, which answered nothing for the 11 s
# until netcfgd's client had a lease. A held connection over it was cut.
#
# So where the interfaces are taken over as they stand, ConnMan is ended by
# SIGKILL, which it cannot act on, so every link, address and route netcfgd is
# to keep stays for it to claim. What ConnMan holds on a port netcfgd's
# configuration does not name -- a link-local address and a default route
# through a spare port with a cable and no DHCP -- is given back first, by
# disconnecting that service, as ConnMan's own stop would have. Under systemd
# its unit restarts on failure, so a runtime drop-in makes SIGKILL the stop
# signal and the restart none, for the one stop, and goes again.
#
# The names are moved by `connman_names_after`, once the managers are down:
# Debian's connman script links /etc/resolv.conf back to ConnMan's file each
# time it is run, `stop` and `zap` among them, so a file written before them
# was undone within a second. The servers are read here, while `connmanctl`
# still has somebody to ask. `back` puts the link back (`resolv` in the record).
resolv_conf=${NCFG_RESOLV_CONF:-/etc/resolv.conf}
config_dir=${NCFG_CONFIG_DIR:-/etc/netcfgd}
connman_servers=
connman_domains=
connman_link=
connman_lets_go() {
	pgrep -x connmand >/dev/null 2>&1 || return 0
	if [ -n "$dry" ]; then
		say "would: move names off ConnMan's proxy and end ConnMan by SIGKILL, links kept"
		return 0
	fi
	named=$(sed -n 's/^[[:space:]]*interface[[:space:]]\{1,\}\([^[:space:]{]*\).*/\1/p' \
		"$config_dir/netcfgd.conf" "$config_dir"/conf.d/*.conf 2>/dev/null | sort -u)
	if command -v connmanctl >/dev/null 2>&1; then
		for service in $(connmanctl services 2>/dev/null | sed -n 's/^\*.[OR] .* \([^ ]*\)$/\1/p'); do
			details=$(connmanctl services "$service" 2>/dev/null)
			device=$(echo "$details" | sed -n 's/^ *Ethernet = \[.*Interface=\([^,]*\),.*/\1/p' | head -n 1)
			if [ -n "$device" ] && ! printf '%s\n' "$named" | grep -qxF -- "$device"; then
				say "ConnMan gives $device back, which netcfgd's configuration does not name"
				connmanctl disconnect "$service" >/dev/null 2>&1 || true
				continue
			fi
			connman_servers="$connman_servers $(echo "$details" | sed -n 's/^ *Nameservers = \[ \(.*\) \]$/\1/p' | tr -d ',')"
			connman_domains="$connman_domains $(echo "$details" | sed -n 's/^ *Domains = \[ \(.*\) \]$/\1/p' | tr -d ',')"
		done
	fi
	connman_servers=$(echo $connman_servers)
	connman_domains=$(echo $connman_domains)
	case "$(readlink -f "$resolv_conf" 2>/dev/null)" in
	*/connman/*) connman_link=$(readlink "$resolv_conf" 2>/dev/null || true) ;;
	esac
	# Its own file names its servers before it goes, and again as soon as it
	# has: until the managers are down its script links /etc/resolv.conf back
	# to that file, and lookups sent to a proxy that is gone fail at once --
	# 0.7 s of them while the switcher waited for the process to be reaped.
	connman_own_file
	if [ -d /run/systemd/system ]; then
		stop_keeping_links connman.service
		connman_own_file
	else
		pkill -KILL -x connmand 2>/dev/null || true
		connman_own_file
		waited=0
		while pgrep -x connmand >/dev/null 2>&1 && [ "$waited" -lt 10 ]; do
			sleep 0.5
			waited=$((waited + 1))
		done
		# OpenRC would call it crashed; it was ended on purpose.
		if openrc_runs; then rc-service connman zap >/dev/null 2>&1 || true; fi
	fi
	connman_own_file
	say "ConnMan ended with every link netcfgd keeps as it was"
}

# Stop a systemd unit with SIGKILL, which its daemon cannot act on, so it leaves
# every address and route it put on a link for netcfgd to take over as they
# stand. Its unit may restart on failure, so a runtime drop-in makes SIGKILL the
# stop signal and the restart none for this one stop, and goes again.
stop_keeping_links() { # $1 the unit
	dropin=/run/systemd/system/$1.d/zz-netcfgd-keep-links.conf
	mkdir -p "${dropin%/*}" &&
		printf '[Service]\nKillSignal=SIGKILL\nSendSIGKILL=no\nRestart=no\n' > "$dropin"
	systemctl daemon-reload >/dev/null 2>&1 || true
	if systemctl is-enabled --quiet "$1" 2>/dev/null; then
		remember manager "$1"
	fi
	systemctl stop "$1" >/dev/null 2>&1 || true
	# Killed, systemd calls the unit failed; it was ended on purpose.
	systemctl reset-failed "$1" >/dev/null 2>&1 || true
	rm -f "$dropin"
	rmdir "${dropin%/*}" 2>/dev/null || true
	systemctl daemon-reload >/dev/null 2>&1 || true
}

# **systemd-networkd drops what DHCP gave it as it stops** (project.md 10.995):
# `KeepConfiguration=` defaults to no, so on the switch a server under networkd
# had no address for 36 s, until netcfgd's client had a lease. Its socket goes
# first, since it starts networkd again on the next netlink message.
networkd_lets_go() {
	[ -d /run/systemd/system ] && systemctl is-active --quiet systemd-networkd.service 2>/dev/null ||
		return 0
	if [ -n "$dry" ]; then
		say "would: end systemd-networkd by SIGKILL, links kept"
		return 0
	fi
	if systemctl is-enabled --quiet systemd-networkd.socket 2>/dev/null; then
		remember manager systemd-networkd.socket
	fi
	systemctl stop systemd-networkd.socket >/dev/null 2>&1 || true
	stop_keeping_links systemd-networkd.service
	say "systemd-networkd ended with every link netcfgd keeps as it was"
}

connman_own_file() {
	[ -n "$connman_link" ] && [ -n "$connman_servers" ] || return 0
	connman_file=$(readlink -f "$resolv_conf" 2>/dev/null || true)
	case "$connman_file" in
	*/connman/*) connman_write_names "$connman_file" ;;
	esac
}

connman_write_names() { # $1 the file
	{
		echo "# Written by $me as ConnMan went, from the servers it forwarded to."
		echo "# netcfgd writes this file from here on."
		[ -z "$connman_domains" ] || echo "search $connman_domains"
		for server in $connman_servers; do echo "nameserver $server"; done
	} > "$1.netcfgd-new" && mv -f "$1.netcfgd-new" "$1"
}

# The second half: ConnMan's resolver file, become a file naming the servers it
# was forwarding to, after the last thing that would link it back has run.
connman_names_after() {
	[ -n "$connman_link" ] && [ -n "$connman_servers" ] || return 0
	case "$(readlink -f "$resolv_conf" 2>/dev/null)" in
	*/connman/*) ;;
	*) return 0 ;;
	esac
	connman_write_names "$resolv_conf" &&
		remember resolv "$connman_link" &&
		say "names go to $connman_servers, as they did through ConnMan"
}

stand_down() {
	manager=$1

	if [ -d /run/systemd/system ]; then
		for unit in $(unit_of "$manager"); do
			if [ "$manager" != netcfgd ] && systemctl is-enabled --quiet "$unit" 2>/dev/null; then
				remember manager "$unit"
			fi
			# **A template is not a unit you can stop.** `foo@.service` never
			# runs; its instances do, and they are named for something this
			# script cannot know -- an interface, a port, a device. So stop and
			# disable the instances by glob, and mask the template itself,
			# which is what stops any future instance starting.
			#
			# systemctl(1): a glob matches "the primary names of units
			# currently in memory", so the stop reaches what is running and
			# silently skips when nothing is. The mask is the half that lasts,
			# and it works on the template because masking is a symlink over
			# the unit file rather than anything to do with instances.
			case "$unit" in
			*@.service)
				run systemctl stop "${unit%@.service}@*.service"
				run systemctl disable "${unit%@.service}@*.service"
				;;
			*)
				run systemctl stop "$unit"
				run systemctl disable "$unit"
				;;
			esac
			# `mask` and not merely `disable`: disable stops it starting at
			# boot and does nothing about another package's dependency, an
			# upgrade, or `systemctl start` typed by hand. A mask is what
			# makes it stay down.
			mask "$unit"
		done
	else
		sysv_down "$manager" manager
	fi

	sweep_children "$manager"

	# The claim it left on interfaces it no longer manages. Removing the files
	# rather than the directory: the directory belongs to that package, and a
	# daemon that starts again should find its own home where it left it.
	for dir in $(claims_of "$manager"); do
		[ -d "$dir" ] || continue
		for claim in "$dir"/*; do
			[ -e "$claim" ] || continue
			say "removing the stale claim $claim"
			run rm -f "$claim"
		done
	done
}

# What netcfgd set up, taken away for whoever runs the network next. Its stop
# holds everything (0134), so a switch away left its firewall filtering with
# nothing on the machine to show it, and a port in its bridge, which the next
# manager could not use, until the machine was restarted (project.md 10.1192).
# netcfgd's own command does it: a configuration naming nothing wants none of
# what it owns, and what is not its own it leaves. After its clients are
# swept, and before the next manager starts.
#
# A link somebody's ssh session or NFS client uses goes too: the switch is what
# was asked for, and the DHCP clients on it have been ended already. Not where
# the root filesystem is on the network, which would end the machine instead.
#
# Not for `none`: a package taken off does not take the network with it.
release_what_it_set() {
	command -v ncfg >/dev/null 2>&1 || return 0
	if [ -n "$dry" ]; then
		say "would: take away the addresses, links and firewall netcfgd set up"
		return 0
	fi
	if awk '$2 == "/" && $3 ~ /^(nfs|cifs|smb|9p|ceph|glusterfs|fuse\.sshfs)/ { found = 1 }
		END { exit !found }' /proc/mounts 2>/dev/null; then
		say "the root filesystem is on the network, so what netcfgd set up stays"
		return 0
	fi
	nothing=$(mktemp -d "${TMPDIR:-/tmp}/netcfgd-select.XXXXXX") || return 0
	echo 'global { in_use { nfs = false; ssh = false; estate = false } }' > "$nothing/netcfgd.conf"
	bound=
	if command -v timeout >/dev/null 2>&1; then bound='timeout 60'; fi
	# shellcheck disable=SC2086 # a command and its argument, or neither.
	if taken=$($bound ncfg apply --oneshot --config-dir "$nothing" --factory-dir "$nothing" 2>&1); then
		if printf '%s\n' "$taken" | grep -q '^ok '; then
			say "took away what netcfgd had set up:"
			printf '%s\n' "$taken" | sed -n 's/^ok  */  /p'
		fi
	else
		say "not all of what netcfgd set up could be taken away; a restart clears it:"
		printf '%s\n' "$taken" | tail -n 3 | sed 's/^/  /'
	fi
	rm -f "$nothing/netcfgd.conf"
	rmdir "$nothing" 2>/dev/null || true
}

# ifupdown sets up what is not there, and fails on what is: `ifup` over an
# address somebody left says *File exists* and leaves the interface out of its
# record. netcfgd's stop holds the network up (0134), so what it left on the
# interfaces `/etc/network/interfaces` names is taken away first. A bridge, a
# bond or a VLAN among them is remade by the same file.
clear_for_ifupdown() {
	command -v ip >/dev/null 2>&1 && command -v ifquery >/dev/null 2>&1 || return 0
	for named in $(ifquery --list -a 2>/dev/null; ifquery --list --allow=hotplug 2>/dev/null); do
		[ "$named" != lo ] && [ -e "/sys/class/net/$named" ] || continue
		case "$(readlink -f "/sys/class/net/$named")" in
		*/devices/virtual/net/*) run ip link delete "$named" ;;
		*)
			run ip address flush dev "$named"
			run ip link set "$named" down
			;;
		esac
	done
}

bring_up() {
	manager=$1
	if [ "$manager" = ifupdown ]; then clear_for_ifupdown; fi
	if [ -d /run/systemd/system ]; then
		# Unmask every unit, but enable and start only the first -- the rest
		# are sockets and `-wait-online` helpers that the daemon's own unit
		# pulls in. Starting `NetworkManager-wait-online` by hand would block
		# until the network is up, which is not what selecting a daemon means.
		for unit in $(unit_of "$manager"); do
			run systemctl unmask "$unit"
		done
		primary=$(unit_of "$manager" | cut -d' ' -f1)
		# Its unit binds this and fails without it (project.md 10.967).
		if [ "$manager" = netcfgd ]; then run mkdir -p -m 0700 /root/.local/share/fuzznet; fi
		run systemctl enable "$primary"
		run systemctl start "$primary"
		# **The wait-online helper is enabled and not started**, and that is
		# the whole of what makes `network-online.target` mean anything.
		# Selecting a daemon masks the other daemons' helpers -- correctly,
		# they belong to what is being stood aside -- and until netcfgd had one
		# of its own that left the target ungated: measured after a switch,
		# `NetworkManager-wait-online`, `systemd-networkd-wait-online` and
		# `connman-wait-online` all masked, with docker, cups-browsed and
		# fwupd-refresh ordered after a target nothing held. Enabling puts it
		# in `network-online.target.wants` for the next boot, which is when it
		# is wanted; starting it now would block this script until the network
		# is up, which is not what selecting a daemon means. Decision 0190.
		for unit in $(unit_of "$manager"); do
			case "$unit" in
			*-wait-online.service) run systemctl enable "$unit" ;;
			esac
		done
	else
		sysv_up "$manager"
	fi
}

# Everything this script knows about, not only the managers. A machine masked
# by the version of this file that conflated the two lists still has
# `wpa_supplicant.service` masked, and `none` is what has to get it back --
# so this walks the radios and tools too, whether or not the current code
# would ever have masked them.
unmask_all() {
	[ -d /run/systemd/system ] || return 0
	# `$revived_over_dbus` is a subset of `$radios $tools` and is not walked
	# separately: an entry that was not already in one of those could be masked
	# and never unmasked. `select_gate.py` asserts the subset holds.
	for entry in $managers $radios $tools; do
		for unit in $(unit_of "$entry"); do
			run systemctl unmask "$unit"
		done
	done
}

# A service the selected manager does not want. **Stopped and disabled; masked
# only where a stop does not hold.** A mask turns "not running" into "cannot be
# started by anything that needs it", so it is reserved for the case where the
# alternative is a service that comes straight back and takes the selected
# manager down with it -- see `revived_over_dbus`, which is the whole of the
# exception and names why each entry is in it.
#
# The rule this replaces was "never masked", and it was right about the
# incident it came from and wrong as a general statement: 10.56's fault was
# masking the supplicant on *every* selection, not masking it at all. This
# function is only ever reached for a service the target does not need, so
# `netcfgd_select.sh networkmanager` cannot arrive here for the supplicant.
stand_aside() {
	# Without systemd there is no D-Bus revival to mask against, so stopping
	# and disabling is the whole of it. dhcpcd's script stops with
	# `dhcpcd -x` and no interface, which dhcpcd(8) applies to the master
	# process only -- netcfgd runs its clients per interface, so they stay.
	if [ ! -d /run/systemd/system ]; then
		sysv_down "$1"
		return 0
	fi
	mask_it=
	if echo " $revived_over_dbus " | grep -q " $1 "; then
		mask_it=yes
	fi
	for unit in $(unit_of "$1"); do
		if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
			remember service "$unit"
		fi
		run systemctl stop "$unit"
		run systemctl disable "$unit"
		# An `if` and not `[ -n "$mask_it" ] && run ...`. Under `set -eu` that
		# list returns 1 when the test is false, and as the last command of the
		# loop it becomes the function's status -- so the first service that is
		# *not* masked would abort the whole script and leave the machine
		# half-switched. Caught by running it.
		if [ -n "$mask_it" ]; then
			mask "$unit"
		fi
	done
}

# A service the selected manager needs. Unmasked first, because an earlier run
# of this script -- or of the version that masked everything -- may have left
# it that way.
ensure_service() {
	if [ ! -d /run/systemd/system ]; then
		sysv_up "$1"
		return 0
	fi
	for unit in $(unit_of "$1"); do
		run systemctl unmask "$unit"
	done
	primary=$(unit_of "$1" | cut -d' ' -f1)
	run systemctl enable "$primary"
	run systemctl start "$primary"
}

# netplan has no daemon to stand down and its configuration outlives this.
warn_about_netplan() {
	for yaml in /etc/netplan/*.yaml /etc/netplan/*.yml; do
		[ -e "$yaml" ] || continue
		say "note: $yaml is still there. netplan renders it into"
		say "  systemd-networkd or NetworkManager configuration, so if either"
		say "  is ever unmasked it comes back with netplan's idea of the"
		say "  network. Nothing here removes your configuration."
		return 0
	done
}

# ---------------------------------------------------------------------------
# **Keeping it so** (project.md 10.1033). Selecting netcfgd stops, disables and
# masks the others, and that is a state at one moment: an upgrade of ifupdown,
# ConnMan or NetworkManager runs its own maintainer scripts afterwards, and
# what those do is theirs to change in any release. Read on the holder's
# machines, 2026-12-14: on OpenRC `update-rc.d connman defaults` is
# `rc-update add`, so every upgrade enabled ConnMan for the next boot again,
# and its `invoke-rc.d connman restart` was let through by the sysv start
# links nobody reads at boot there -- ConnMan back beside netcfgd, taking the
# links down as it goes. So nothing here reads a package's scripts. It asks
# the init system what a rival can do now -- start at boot, run, be started by
# a package -- whatever made it so, and stands it down again: after every dpkg
# run (apt's hook and dpkg's triggers), and from the daemon itself, which
# catches what neither anticipates.

# Whether netcfgd is what this machine was told to run: enabled at boot.
netcfgd_owns() {
	if [ -d /run/systemd/system ]; then
		systemctl is-enabled --quiet netcfgd.service 2>/dev/null
	elif procd_runs; then
		/etc/init.d/netcfgd enabled 2>/dev/null
	elif openrc_runs; then
		rc-update show -v 2>/dev/null | grep -q '^ *netcfgd | *[a-z]'
	else
		sysv_enabled netcfgd
	fi
}

# A manager's daemon, by `comm`, for "is it running" where there is no unit
# to ask. ifupdown has none: its running is the record it keeps.
daemon_of() {
	case "$1" in
	networkmanager) echo NetworkManager ;;
	networkd) echo systemd-network ;;
	connman) echo connmand ;;
	wicd) echo wicd ;;
	netifd) echo netifd ;;
	esac
}

# Whether a script has a start link in /etc/rc?.d: what a sysv-rc boot reads.
# **Not asked on OpenRC**, where nothing boots from them and the switch leaves
# them alone (`tests/live/select.sh`); invoke-rc.d does read them there, and
# the policy file below is what answers it.
sysv_start_link() {
	for link in /etc/rc[S2345].d/S[0-9][0-9]"$1"; do
		if [ -e "$link" ]; then return 0; fi
	done
	return 1
}

# What a rival can do now: start at boot, run, or be started by a package.
# Each a line, empty when nothing; asked of the init system and /proc only.
revived() {
	if [ -d /run/systemd/system ]; then
		for unit in $(unit_of "$1"); do
			state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
			case "$state" in
			'' | masked | masked-runtime | not-found) ;;
			*) echo "$unit is $state, not masked" ;;
			esac
			case "$unit" in
			*@.service) ;;
			*) if systemctl is-active --quiet "$unit" 2>/dev/null; then echo "$unit runs"; fi ;;
			esac
		done
	else
		for script in $(script_of "$1"); do
			[ -x "/etc/init.d/$script" ] || continue
			if procd_runs; then
				if "/etc/init.d/$script" enabled 2>/dev/null; then echo "$script starts at boot"; fi
				continue
			fi
			if openrc_runs; then
				if rc-update show -v 2>/dev/null | grep -q "^ *$script | *[a-z]"; then
					echo "$script is in an OpenRC runlevel"
				fi
				if [ -e "/run/openrc/started/$script" ]; then echo "$script is started"; fi
			elif sysv_start_link "$script"; then
				echo "$script has a start link"
			fi
		done
	fi
	if [ "$1" = ifupdown ] && [ -s /run/network/ifstate ] && grep -qv '^lo=' /run/network/ifstate; then
		echo "ifupdown holds $(grep -v '^lo=' /run/network/ifstate | cut -d= -f1 | tr '\n' ' ')"
	fi
	program=$(daemon_of "$1")
	if [ -n "$program" ]; then
		for pid in $(pids_by_comm "$program"); do
			if in_our_netns "$pid"; then
				echo "$program runs (pid $pid)"
				break
			fi
		done
	fi
}

# OpenRC's record that a manager's script is started, cleared without running
# the script: `rc-service zap` runs it, and a Debian script does what it does
# at the top whatever the verb (ConnMan's relinks /etc/resolv.conf). The record
# is a link in /run/openrc/started, which is all `zap` takes away.
clear_openrc_record() {
	for script in $(script_of "$1"); do
		if [ -L "/run/openrc/started/$script" ] || [ -e "/run/openrc/started/$script" ]; then
			say "OpenRC's record says $script is started and nothing of it runs: cleared"
			run rm -f "/run/openrc/started/$script"
		fi
	done
}

# **ifupdown's udev hook** runs `ifup` -- or, under systemd, starts `ifup@` --
# for every `allow-hotplug` interface that appears, outside any init script:
# at every boot, by udev's coldplug, and whenever a driver comes back. Standing
# `networking` down never reached it. A rules file of the same name in
# /etc/udev/rules.d replaces the package's (udev(7)); this one holds a comment
# and nothing else, and it is found by what the package's file runs rather
# than by its name, which a release can change.
hotplug_marker='# netcfgd: ifupdown hotplug is held off while netcfgd runs the network.'
udev_rules=${NCFG_UDEV_RULES_DIR:-/etc/udev/rules.d}
hotplug_rules() {
	for dir in /lib/udev/rules.d /usr/lib/udev/rules.d; do
		for file in "$dir"/*.rules; do
			if [ -e "$file" ] && grep -qE 'ifupdown-hotplug|net\.agent|ifup@' "$file"; then
				echo "${file##*/}"
			fi
		done
	done | sort -u
}
hotplug_held_by_us() {
	[ -e "$1" ] && [ "$(head -n 1 "$1" 2>/dev/null)" = "$hotplug_marker" ]
}
hold_hotplug() {
	for name in $(hotplug_rules); do
		over=$udev_rules/$name
		if hotplug_held_by_us "$over"; then continue; fi
		if [ -e "$over" ]; then
			say "note: $over is somebody else's; ifupdown's hotplug hook is left to it"
			continue
		fi
		say "holding ifupdown's hotplug hook off ($over)"
		[ -n "$dry" ] && continue
		# **A write refused is said, never fatal**: under `set -eu` a failed
		# redirection ends the script, and this runs in the middle of a
		# switch -- a read-only /etc, a sandbox -- that must finish.
		if ! { mkdir -p "$udev_rules" && printf '%s\n%s\n%s\n' "$hotplug_marker" \
			"# Its package's rule ran ifup beside netcfgd for each allow-hotplug interface." \
			"# netcfgd_select.sh removes this when anything else is selected." > "$over"; } 2>/dev/null; then
			say "  could not write $over; ifupdown's hotplug may run ifup beside netcfgd"
		fi
	done
}
release_hotplug() {
	for over in "$udev_rules"/*.rules; do
		if hotplug_held_by_us "$over"; then
			say "giving ifupdown its hotplug hook back"
			run rm -f "$over"
		fi
	done
}

# **invoke-rc.d asks /usr/sbin/policy-rc.d** before a maintainer script
# starts, restarts or reloads a service (invoke-rc.d(8)), on sysvinit, OpenRC
# and systemd alike, and it is how Debian policy (9.3.3) says a package must
# start one. While netcfgd runs the network it forbids that for the daemons it
# replaced and allows everything else; a forbidden action is not an error to
# the package. Written only where there is none: a file that is somebody
# else's -- a container's, a build root's -- is theirs, and said so.
policy_file=${NCFG_POLICY_RC_D:-/usr/sbin/policy-rc.d}
policy_marker='# netcfgd: no package starts a network daemon netcfgd replaced.'
policy_held_by_us() {
	[ -e "$policy_file" ] && sed -n 2p "$policy_file" 2>/dev/null | grep -qxF -- "$policy_marker"
}
hold_policy() {
	if [ -e "$policy_file" ] && ! policy_held_by_us; then
		say "note: $policy_file is somebody else's; a package may still start what"
		say "  netcfgd replaced, and '$me reassert' stands it down after"
		return 0
	fi
	names=
	for entry in $managers dhcpcd; do
		[ "$entry" = netcfgd ] && continue
		names="$names $(script_of "$entry") $(unit_of "$entry")"
	done
	names=$(echo $names)
	if policy_held_by_us && grep -qxF -- "rivals=' $names '" "$policy_file"; then return 0; fi
	say "keeping packages from starting what netcfgd replaced ($policy_file)"
	[ -n "$dry" ] && return 0
	if ! { cat > "$policy_file.netcfgd-new"; } 2>/dev/null <<POLICY
#!/bin/sh
$policy_marker
# Asked by invoke-rc.d as: [--quiet] ID "ACTIONS" [RUNLEVEL]. While netcfgd
# runs this machine's network, the network daemons it replaced are not
# started by a package -- an upgrade restarting one would take the links from
# netcfgd. Everything else is allowed. netcfgd_select.sh removes this file
# when anything else is selected.
rivals=' $names '
[ "\$1" = --quiet ] && shift
case "\$rivals" in
*" \$1 "*) ;;
*) exit 0 ;;
esac
for action in \$2; do
	case "\$action" in
	stop | force-stop | status | "(stop)") ;;
	*) exit 101 ;;
	esac
done
exit 0
POLICY
	then
		say "  could not write $policy_file; a package may start what netcfgd replaced"
		return 0
	fi
	if ! { chmod 0755 "$policy_file.netcfgd-new" && mv -f "$policy_file.netcfgd-new" "$policy_file"; } 2>/dev/null; then
		rm -f "$policy_file.netcfgd-new" 2>/dev/null || true
		say "  could not put $policy_file in place; a package may start what netcfgd replaced"
	fi
	return 0
}
release_policy() {
	if policy_held_by_us; then
		say "packages may start network daemons again ($policy_file removed)"
		run rm -f "$policy_file"
	fi
}

# ---------------------------------------------------------------------------

# **Captured here, before a single unit is stopped.** Stopping netcfgd.service
# deletes /run/netcfgd and takes the dhcpcd markers with it, so anything that
# reads them afterwards reads an empty directory and sweeps nothing. This is the
# one piece of state that has to outlive the stop.
netcfgd_clients=$(netcfgd_dhcpcd_clients)

# The manager this machine runs now, other than `$1`: the first whose init
# script is enabled. Asked of procd's scripts only, which answer `enabled`.
enabled_manager_other_than() {
	for manager in $managers; do
		[ "$manager" = "$1" ] && continue
		for script in $(script_of "$manager"); do
			if [ -x "/etc/init.d/$script" ] && "/etc/init.d/$script" enabled 2>/dev/null; then
				echo "$manager"
				return 0
			fi
		done
	done
	return 0
}

# A switch that undoes itself unless `confirm` comes in time: $1 is what to
# select then. Detached from the operator's session, which is the one most
# likely to be cut by the switch: HUP ignored, the terminal let go. **It acts
# only on its own switch's record**, by the token this run writes: a watcher a
# supersede failed to stop must not wake to a newer switch's record and undo
# that one instead.
start_watcher() {
	case "$0" in
	/*) self=$0 ;;
	*) self=$(pwd)/$0 ;;
	esac
	token=$$
	(
		trap '' HUP
		sleep "$window"
		mine=
		read -r _ _ _ mine < "$pending" 2>/dev/null || true
		if [ "$mine" = "$token" ]; then
			rm -f "$pending"
			command -v logger >/dev/null 2>&1 &&
				logger -t netcfgd_select "no confirm within ${window}s: back to $1"
			"$self" "$1" --confirm=0 --no-wait
		fi
	) < /dev/null > /dev/null 2>&1 &
	echo "$1 $target $! $token" > "$pending"
}

# Make a held switch stick: the old manager disabled, the new one enabled.
keep_switch() {
	previous=$1
	selected=$2
	for script in $(script_of "$previous"); do
		[ -x "/etc/init.d/$script" ] && run "/etc/init.d/$script" disable
	done
	for script in $(script_of "$selected"); do
		if [ -x "/etc/init.d/$script" ]; then
			run "/etc/init.d/$script" enable
			break
		fi
	done
}

if [ "$target" = confirm ]; then
	if [ ! -f "$pending" ]; then
		say "no switch is waiting to be confirmed"
		exit 1
	fi
	read -r previous selected watcher _ < "$pending" || true
	run rm -f "$pending"
	# The watcher found no pending file would do nothing; stopped anyway, so
	# a second switch inside the same window does not meet it.
	if [ -n "${watcher:-}" ] && [ -d "/proc/$watcher" ]; then
		run kill "$watcher" 2>/dev/null || true
	fi
	if [ "$previous" = back ]; then
		# Made whole already; only the undoing is called off.
		say "$selected is kept"
	else
		keep_switch "$previous" "$selected"
		say "$selected is kept; $previous is disabled and stays down at the next boot"
	fi
	exit 0
fi
# **A new switch supersedes one that waits**, rather than being refused: the
# commonest thing to want inside the window is the switch back, and a script
# that runs `$me netifd` -- or `none`, on removal -- has to work then as at any
# other time. So the watcher is stopped and the record dropped, and the switch
# goes on as if none were pending. Back to the old manager it is made at once,
# since that one is still enabled and there is nothing to hold; the same switch
# again starts its window afresh. **What a superseding switch falls back to is
# never the unconfirmed one it replaced**: a held switch disables nothing, so
# the last confirmed manager is still the only one enabled, and the fallback
# is computed afresh as that (`enabled_manager_other_than`).
if [ -f "$pending" ] && [ -z "$dry" ]; then
	read -r waiting_previous waiting_selected waiting_watcher _ < "$pending" || true
	say "superseding the switch to ${waiting_selected:-?} that was waiting to be confirmed"
	run rm -f "$pending"
	if [ -n "${waiting_watcher:-}" ] && [ -d "/proc/$waiting_watcher" ]; then
		run kill "$waiting_watcher" 2>/dev/null || true
	fi
fi

# Selecting anything else is a choice of its own, and what netcfgd replaced
# before it is no longer where `back` leads.
case "$target" in
netcfgd | back | none | reassert) ;;
*) [ -n "$dry" ] || rm -f "$replaced" ;;
esac
# Held only while netcfgd runs the network: any other selection, `back` and
# `none` give them back first.
case "$target" in
netcfgd | reassert | confirm) ;;
*)
	release_policy
	release_hotplug
	;;
esac

case "$target" in
back)
	if [ ! -s "$replaced" ]; then
		say "there is no record of what netcfgd replaced here; name one instead:"
		say "  $me ifupdown, or networkmanager, networkd, connman"
		exit 1
	fi
	say "standing netcfgd down for what ran before it"
	stand_down netcfgd
	release_what_it_set
	undivert
	started=
	# All of them first: what is started next may need one that is only masked.
	if [ -d /run/systemd/system ]; then
		while read -r role service; do
			if [ "$role" = masked ]; then run systemctl unmask "$service"; fi
		done < "$replaced"
	fi
	while read -r role service; do
		[ "$role" != masked ] || continue
		[ "$role" != resolv ] || continue
		say "  $service"
		if [ -d /run/systemd/system ]; then
			run systemctl unmask "$service"
			run systemctl enable "$service"
			if [ "$role" = manager ]; then run systemctl start "$service"; fi
		elif procd_runs; then
			run "/etc/init.d/$service" enable
			if [ "$role" = manager ]; then run "/etc/init.d/$service" start; fi
		else
			if openrc_runs; then
				run rc-update add "$service" "$(openrc_level_of "$service")"
			elif command -v update-rc.d >/dev/null 2>&1; then
				run update-rc.d "$service" enable
			fi
			if [ "$role" = manager ]; then
				if [ "$service" = networking ]; then clear_for_ifupdown; fi
				if openrc_runs; then
					run rc-service "$service" start
				else
					run "/etc/init.d/$service" start
				fi
			fi
		fi
		started=yes
	done < "$replaced"
	# The names, once what writes them runs again.
	resolv_link=$(sed -n 's/^resolv //p' "$replaced" | head -n 1)
	if [ -n "$resolv_link" ]; then run ln -sfn "$resolv_link" "$resolv_conf"; fi
	if [ -n "$started" ] && confirm_online back; then
		[ -n "$dry" ] || rm -f "$replaced"
		say "the machine is as it was before netcfgd"
	else
		say "what ran before netcfgd is started again; the network is not up"
		exit 1
	fi
	;;
reassert)
	# Exit 0: nothing had come back. 3: something had, and was stood down
	# again -- the daemon's alarm. 4: netcfgd is not the selected daemon here,
	# or a held switch has not been confirmed -- the daemon then yields an
	# interface another manager claims, as it always did.
	# Silent when there is nothing to keep, since apt runs this after every
	# dpkg run on every machine with the package. A held switch keeps the old
	# manager enabled on purpose until it is confirmed, so it is left alone.
	if ! netcfgd_owns || [ -e "$pending" ]; then
		exit 4
	fi
	again=
	for manager in $managers; do
		[ "$manager" = netcfgd ] && continue
		found=$(revived "$manager") || true
		[ -n "$found" ] || continue
		# **Only OpenRC's record says it is started, and nothing of it runs**:
		# bookkeeping from a boot before the switch (the ml350's said ConnMan
		# and ifupdown were started two days after netcfgd took over). Its
		# script is not run for that -- ConnMan's relinks /etc/resolv.conf to
		# its own file whenever it is run, any verb, and with ConnMan gone the
		# machine would lose its names -- the record is cleared, and nothing
		# is said to have come back.
		if openrc_runs && ! printf '%s\n' "$found" | grep -qv ' is started$'; then
			clear_openrc_record "$manager"
			continue
		fi
		printf '%s\n' "$found" | while read -r line; do say "came back: $line"; done
		# The interfaces stay as netcfgd holds them, as `--keep-up` does.
		case "$manager" in
		ifupdown) release_from_ifupdown ;;
		connman) connman_lets_go ;;
		networkd) networkd_lets_go ;;
		esac
		stand_down "$manager"
		# **OpenRC keeps its own record of what is started**, and a stop the
		# script refused -- ifupdown's with a network filesystem mounted, the
		# ml350's NAS -- leaves it saying `started`, which every later look
		# would take for the manager come back: stood down, alarmed and the
		# clients rebound each minute, for ever. Nothing of it runs now, so
		# the record is reset, as `connman_lets_go` does for ConnMan.
		if openrc_runs; then clear_openrc_record "$manager"; fi
		again=yes
	done
	connman_names_after
	for service in $radios $tools; do
		found=$(revived "$service") || true
		case "$found" in
		*'is enabled'* | *'in an OpenRC runlevel'* | *'has a start link'* | *'starts at boot'*)
			say "came back: $(printf '%s\n' "$found" | head -n 1)"
			stand_aside "$service"
			again=yes
			;;
		esac
	done
	hold_hotplug
	hold_policy
	if [ -n "$again" ]; then
		say "stood down again; netcfgd runs the network"
		exit 3
	fi
	;;
none)
	# What `postrm` calls. Unmask everything and start nothing: the operator
	# chooses what runs next, and a machine that has just had its network
	# daemon removed must not be left unable to run any of them.
	say "standing netcfgd down and unmasking every network daemon"
	# **netcfgd's own processes, which nothing else will ever stop.**
	# `KillMode=process` keeps the supplicant and the DHCP clients alive
	# across a stop on purpose (0134, 0142), so stopping the service leaves
	# them holding the radio and the lease. This is `prerm`'s call, which
	# means netcfgd is going away and there is no later run to collect them.
	#
	# The old version unmasked and did nothing else, then said "nothing is
	# running the network now" -- which was false in exactly the case it was
	# written for. Reported: "I STILL had to kill orphaned dhcpcd and
	# wpa_supplicant after running the script to switch to none."
	if [ -d /run/systemd/system ]; then
		for unit in $(unit_of netcfgd); do
			run systemctl stop "$unit"
		done
	else
		# Stopped and left enabled, as the units are: this is prerm's call,
		# and the postrm's purge removes the links with the script.
		for script in $(script_of netcfgd); do
			if [ -x "/etc/init.d/$script" ]; then
				run "/etc/init.d/$script" stop
			fi
		done
	fi
	sweep_children netcfgd
	# **Only netcfgd's, and deliberately not every manager's.** `none` means
	# netcfgd stops, not that the machine loses its network: an operator
	# removing the package while NetworkManager runs must keep the connection
	# they are removing it over. Nothing here touches another manager's
	# processes -- `sweep_children` takes only what carries netcfgd's marker.
	unmask_all
	# Diversions outlive the package that made them, so this is the one
	# chance to undo them. A machine left with connmand renamed and netcfgd
	# gone has a daemon that cannot start and nothing saying why.
	undivert
	say "netcfgd is stopped and every network daemon is unmasked."
	say "  what it had set up, its firewall too, stays until the machine restarts."
	say "  anything else that was running still is. If nothing is, start one:"
	say "  systemctl enable --now NetworkManager"
	;;
*)
	say "selecting $target"
	previous=
	if procd_runs && [ "$window" -gt 0 ] && [ -z "$dry" ]; then
		previous=$(enabled_manager_other_than "$target")
		[ -n "$previous" ] && holding=yes
	fi

	# 1. The rival managers. Only these are masked, because only these
	#    compete for the interfaces.
	if [ "$target" = netcfgd ] && command -v ip >/dev/null 2>&1; then note_before; fi
	if [ "$target" = netcfgd ] && [ -z "$keep_up" ] && network_mounted; then
		say "a network filesystem is mounted, so ifupdown does not take the interfaces down"
		keep_up=yes
	fi
	if [ "$target" = netcfgd ] && [ -n "$keep_up" ]; then
		release_from_ifupdown
		connman_lets_go
		networkd_lets_go
	fi
	for manager in $managers; do
		[ "$manager" = "$target" ] && continue
		stand_down "$manager"
	done
	if [ "$target" != netcfgd ]; then release_what_it_set; fi
	connman_names_after

	# 2. The radios and tools, decided by what the selected manager needs
	#    rather than by which of them is the target. This is the half that
	#    was wrong: standing every non-target entry down masked
	#    wpa_supplicant.service for *every* selection, including the one that
	#    selects NetworkManager -- which cannot scan without it.
	wanted=$(needs_of "$target")
	for service in $radios $tools; do
		if echo " $wanted " | grep -q " $service "; then
			say "$target needs $service"
			ensure_service "$service"
		else
			stand_aside "$service"
		fi
	done
	# **The persistence pass, and it runs after everything else.** Standing a
	# service down and signalling what it left is enough on any ordinary
	# machine; a program still running here has survived a stop, a disable, a
	# mask and a SIGTERM, which is the "if they still persist" case.
	#
	# Checked once, after all the managers, rather than inside stand_down:
	# one manager's child is another's, and killing dhclient while standing
	# NetworkManager down then finding it again under ifupdown is not
	# persistence, it is two owners.
	for program in $divertible; do
		for pid in $(pids_by_comm "$program"); do
			is_netcfgds "$pid" && continue
			in_our_netns "$pid" || continue
			divert "$program"
			# Signal it again now the binary cannot come back. Without this
			# the running copy stays up until something restarts it, which is
			# exactly what will not happen any more.
			run kill "$pid"
			break
		done
	done

	bring_up "$target"
	if [ "$target" = netcfgd ]; then
		hold_hotplug
		hold_policy
	fi
	warn_about_netplan
	if [ -n "$holding" ]; then
		start_watcher "$previous"
		say "$target runs now; $previous is stopped and still enabled"
		say "  '$me confirm' within ${window}s keeps $target, or $previous comes back"
	fi
	# **The announcement is now conditional on the network existing**, which
	# is the whole of what a person means by "did the switch work". The same
	# reasoning as the "no binary renamed" line below, applied to the sentence
	# that matters most: a summary that cannot report the unusual outcome is
	# worse than none, because it is read instead of looking.
	if [ -n "$dry" ]; then
		say "nothing was changed; without --dry-run, $target would run the network now"
		exit 0
	fi
	settled=yes
	if [ "$target" = netcfgd ] && ! procd_runs; then
		settle || settled=
		if [ -n "$keep_up" ]; then claim_addresses; fi
	fi
	if [ -n "$settled" ] && confirm_online "$target"; then
		say "$target is now this machine's network daemon"
		if [ "$target" = netcfgd ] && [ -n "$confirm_asked" ] && [ "$window" -gt 0 ] &&
			[ -z "$holding" ] && [ -s "$replaced" ]; then
			start_watcher back
			say "  '$me confirm' within ${window}s keeps it, or what ran before comes back"
		fi
	else
		say "$target is selected and its units are running; the network is not up"
		# A machine that had a network and lost it to this switch is given
		# it back: whoever asked may be on the far end of it. A held switch
		# has a window of its own for that, and a longer one.
		if [ "$target" = netcfgd ] && [ -n "$was_online" ] && [ -z "$stay$holding" ] &&
			[ -s "$replaced" ]; then
			say "going back to what ran before; '$me --stay' would not"
			# Not what was asked for, however well it goes.
			sh "$0" back || true
			exit 1
		fi
		say "  nothing here has been undone -- '$me <other>' switches again"
		exit 1
	fi
	# **Said only when it is true.** The first version printed "no binary
	# renamed" unconditionally, which is the common case and becomes a lie
	# the moment the persistence pass above fires -- a summary that cannot
	# report the unusual outcome is worse than none, because it is read
	# instead of `dpkg-divert --list`.
	if [ -n "$renamed" ]; then
		say "  no package was removed; renamed:$renamed"
		say "  'dpkg-divert --list' shows them, and '$me none' puts them back"
	else
		say "  no package was removed and no binary renamed"
	fi
	say "  run '$me none' to unmask everything again"
	;;
esac
