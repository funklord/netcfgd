#!/bin/sh
# netcfgd_select.sh's systemd paths, on a machine with no systemd.
#
# WHY THIS EXISTS
#   The switcher shipped having only ever been run under `--dry-run`, on a
#   development machine with no systemd, and it broke a real one: it masked
#   `wpa_supplicant.service` for *every* selection, because the supplicant sat
#   in the same list as the managers. NetworkManager does not talk to radios
#   itself -- it drives wpa_supplicant over D-Bus -- so NM came up, showed the
#   device and found no networks. Selecting `networkmanager` broke
#   NetworkManager.
#
#   netcfgd was unaffected, which is why it was invisible from the tree: it
#   spawns the wpa_supplicant *binary* with its own `-P` marker and never
#   wants the service. The machine ended with no daemon able to use the radio,
#   which is 0145's outcome by a new route.
#
# HOW IT RUNS WITHOUT SYSTEMD
#   A mount namespace, a tmpfs over /run so `/run/systemd/system` can be
#   created, and a `systemctl` on PATH that records its arguments and exits 0.
#   That is enough: what is under test is *which units this script acts on*,
#   which is a property of the script and not of systemd. What it cannot test
#   is whether systemd then does the right thing, and nothing here pretends
#   to -- the same honesty `killmode.sh` states about checking a declaration
#   rather than a behaviour.
#
#   **A network namespace too, and its absence was a live hazard.** This runs
#   the switcher for real rather than with `--dry-run` -- the `systemctl` calls
#   are caught by the stub, but `kill` is not stubbed and `unshare -rm` shares
#   the host's network namespace. So `stand_down networkmanager` found the
#   machine's actual `wpa_supplicant` by `pgrep -x`, `is_netcfgds` said it was
#   not netcfgd's, `in_our_netns` said it *was* ours because the namespace was
#   shared -- and the test killed the supplicant carrying the network of
#   whoever ran it as root. Nothing in it was wrong except the missing `-n`.
#
#   With `-n` the switcher's own 0167 exclusion does the work: every host
#   process is in a different netns, so none is signalled. That would leave the
#   kill path with no coverage at all, so the namespace gets a process of its
#   own to find -- `sleep` copied to a file named `wpa_supplicant`, which is
#   what `pgrep -x` matches on, since it reads `comm` and a `#!` script would
#   be `sh`.
#
# POSIX sh.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
select_sh="$repo/packaging/netcfgd_select.sh"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "select.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "select.sh: skipping: $1"
	exit 0
}

[ -r "$select_sh" ] || skip "netcfgd_select.sh is not there"
unshare -rm true 2>/dev/null || skip "no user and mount namespaces here"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-select.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/bin"

# Records and does nothing. `exit 0` because the script reads no status from
# it -- and a stub that failed would test the script's error handling rather
# than its choices.
cat > "$work/bin/systemctl" <<'STUB'
#!/bin/sh
echo "$@" >> "$SEL_LOG"
# What a unit is stopped under, where a runtime drop-in says (10.995).
if [ "${1:-}" = stop ] && [ -n "${2:-}" ]; then
	for f in "/run/systemd/system/$2.d"/*.conf; do
		[ -f "$f" ] && echo "dropin $2: $(tr '\n' ' ' < "$f")" >> "$SEL_LOG"
	done
fi
exit 0
STUB
cat > "$work/bin/deb-systemd-invoke" <<'STUB'
#!/bin/sh
echo "invoke $@" >> "$SEL_LOG"
STUB
# **dhcpcd, because it cannot be swept by argv and is stopped by its own verb.**
# Records rather than acts, like the systemctl stub: what is under test is
# whether the script reaches for `dhcpcd -4 -k <iface>` on the right selections,
# which is a property of the script.
cat > "$work/bin/dhcpcd" <<'STUB'
#!/bin/sh
echo "dhcpcd $@" >> "$SEL_LOG"
STUB
chmod +x "$work/bin/systemctl" "$work/bin/deb-systemd-invoke" "$work/bin/dhcpcd"

# **Two decoys, because the sweep is a question about ownership and one decoy
# can only ever answer half of it.** `sweep_children` takes the processes
# belonging to the manager standing down: somebody else's when that is
# NetworkManager, netcfgd's own when it is netcfgd. A test with one process
# cannot tell a correct sweep from one that kills everything it finds.
#
# Both must be named `wpa_supplicant`, because `pgrep -x` matches `comm`, which
# the kernel takes from the executable file -- so they are two copies under that
# name in different directories. A `#!` wrapper would be `sh` and never match.
#
#   theirs  plain argv -- stands in for NetworkManager's
#   ours    with `/run/netcfgd/` in its argv -- stands in for a backend
#           netcfgd started and `KillMode=process` left behind (0140)
#
# The trailing path puts the marker in argv while the process sleeps, which is
# what `is_netcfgds` reads.
#
# **Copies of `python3`, because busybox dispatches on argv[0].** These were
# copies of `sleep` and `sh` until 2026-10-23, which works only where those are
# real programs: on Alpine both are symlinks to busybox and `cp` follows them,
# so each decoy was a busybox looking for an applet named `wpa_supplicant`,
# printing `applet not found` and exiting at once. All three ownership checks
# here then read 0 where they wanted 1, about a sweep that was behaving
# correctly.
#
# **And passing the applet as argv[1] does not fix it**, which was this
# session's first attempt: busybox falls back to argv[1] only when argv[0] is
# itself named `busybox`, so `wpa_supplicant sleep 120` fails exactly as
# before. Measured, after the fix was written and before it was believed.
#
# `python3` ignores its own name, and a copy of it elsewhere still finds its
# standard library -- measured on both glibc and musl, where `comm` reads
# `wpa_supplicant` in each case. The suite already needs python3 for the fake
# supplicant, so this adds no dependency.
mkdir -p "$work/theirs" "$work/ours"
[ -n "$(command -v python3)" ] || skip "no python3, which the decoys are copies of"
cp "$(command -v python3)" "$work/theirs/wpa_supplicant" 2>/dev/null || true
cp "$(command -v python3)" "$work/ours/wpa_supplicant" 2>/dev/null || true
# **A dhcpcd process too, or the check that dhcpcd is never argv-swept passes by
# finding nothing.** Measured: putting `dhcpcd` back into `children_of` fails no
# check at all without this, because the sweep runs `pgrep -x dhcpcd` in a
# namespace that has none. Not the `$work/bin/dhcpcd` stub, which is a script
# and whose `comm` is `sh`.
cp "$(command -v python3)" "$work/theirs/dhcpcd" 2>/dev/null || true


# One namespace per target, with fresh decoys each time. The three targets used
# to share one, so a decoy killed by the first was already gone for the third
# and `none` could not be tested at all.
for target in netcfgd networkmanager none; do
	SEL_LOG="$work/$target.log"; export SEL_LOG
	: > "$SEL_LOG"
	unshare -rmn sh -c '
		set -eu
		work=$1; sel=$2; target=$3
		mount -t tmpfs tmpfs /run
		# Where the switcher keeps what netcfgd replaced (10.966).
		mount -t tmpfs tmpfs /var/lib
		mkdir -p /run/systemd/system
		# netcfgd names every dhcpcd it starts with one of these (0143). The
		# directory listing is the client list, and it has to be read before
		# anything stops netcfgd -- a real stop deletes /run/netcfgd and takes
		# it away, which is the ordering this fixture exists to pin.
		mkdir -p /run/netcfgd/dhcpcd
		: > /run/netcfgd/dhcpcd/probe0-4.conf
		: > /run/netcfgd/dhcpcd/probe1-6.conf
		export PATH="$work/bin:$PATH"
		# Bounded twice: each exits on its own, and each is signalled below
		# whether or not the switcher reached it.
		theirs= ours=
		if [ -x "$work/theirs/wpa_supplicant" ]; then
			"$work/theirs/wpa_supplicant" -c "import time; time.sleep(120)" &
			theirs=$!
		fi
		theirdh=
		if [ -x "$work/theirs/dhcpcd" ]; then
			"$work/theirs/dhcpcd" -c "import time; time.sleep(120)" &
			theirdh=$!
		fi
		if [ -x "$work/ours/wpa_supplicant" ]; then
			"$work/ours/wpa_supplicant" -c "import time; time.sleep(120)" \
				/run/netcfgd/supplicant/decoy.pid &
			ours=$!
		fi
		# Let them reach the process table before the switcher looks.
		waited=0
		while [ "$waited" -lt 20 ]; do
			[ -r "/proc/$ours/cmdline" ] && break
			waited=$((waited + 1))
			sleep 0.05
		done
		# **--no-wait, and it is not a convenience.** Since the switcher
		# confirms the machine is online before announcing success, and this
		# namespace has no network by construction (that is the whole point of
		# -n), every invocation here would otherwise sit out the full deadline
		# and then correctly report failure. What is under test is which units
		# the script acts on; the confirmation has its own checks below.
		sh "$sel" --no-wait "$target" > "$work/$target.out" 2>&1 || true
		# Which survived, recorded from inside where the pids mean something.
		#
		# **`if`, never a trailing `&&`.** Under `set -eu` a false
		# `[ ... ] && cmd` returns 1, and as the last command of this block it
		# aborts before the cleanup below -- which leaked a decoy onto the host
		# and, the failure propagating to the outer `set -e`, killed the whole
		# test before a single check printed. Third time this shape has cost
		# something in this file; written out longhand now.
		#
		# No apostrophes anywhere in this block: it is inside `sh -c ...` under
		# single quotes, and one in a comment ends the quoting. That cost a
		# syntax error on the very edit that added the note above.
		#
		# **Read `/proc/<pid>/cmdline`; do not stat it and do not use
		# `kill -0`.** Both of the obvious forms are wrong in opposite
		# directions. `kill -0` reports a zombie as alive -- these are children
		# of this shell, so a signalled one stays a zombie until it is waited
		# for -- and that read both decoys as surviving every sweep, failing
		# three checks that were describing correct behaviour. `[ -s ]` is
		# worse: procfs reports size 0 for every file, so it calls a *live*
		# process dead and the same checks pass by accident. Measured both ways
		# before this line was written. Reading the content answers correctly
		# for both.
		: > "$work/$target.alive"
		if [ -n "$theirs" ] && [ -n "$(tr -d "\0" 2>/dev/null < "/proc/$theirs/cmdline")" ]; then
			echo theirs >> "$work/$target.alive"
		fi
		if [ -n "$ours" ] && [ -n "$(tr -d "\0" 2>/dev/null < "/proc/$ours/cmdline")" ]; then
			echo ours >> "$work/$target.alive"
		fi
		if [ -n "$theirs" ]; then
			kill "$theirs" 2>/dev/null || true
		fi
		if [ -n "$ours" ]; then
			kill "$ours" 2>/dev/null || true
		fi
		# **By pid, never by `pgrep -x dhcpcd`.** The namespace shares the
		# host pid namespace, so a name sweep here reaches the machine own
		# running client -- which on a box where netcfgd is the network daemon
		# is the thing carrying the network. The switcher is protected from
		# that by its 0167 netns check; a raw cleanup loop is not.
		if [ -n "$theirdh" ]; then
			kill "$theirdh" 2>/dev/null || true
		fi
		exit 0
	' sh "$work" "$select_sh" "$target" || true
done

# **Whatever the namespace did not reap.** The decoys share the host's pid
# namespace -- `unshare -rmn` takes mount, network and user, not pid -- so a
# block that dies before its own cleanup leaves them visible to everything.
# They are harmless (a different netns, so the real switcher's 0167 check skips
# them) and they are still this script's to remove.
for pid in $(pgrep -x wpa_supplicant 2>/dev/null || true); do
	if grep -qa "$work" "/proc/$pid/cmdline" 2>/dev/null; then
		kill "$pid" 2>/dev/null || true
	fi
done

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
count() { grep -c "^$2" "$work/$1.log" 2>/dev/null | head -1; }

# **The regression, asserted where it actually lives.** 10.56 masked
# `wpa_supplicant.service` on *every* selection, including the one that hands
# the machine to NetworkManager -- which drives the supplicant over D-Bus and
# came up unable to scan. The invariant is therefore about the
# **NetworkManager** selection and about recovery, not about masking as such:
# the first version of these checks read "never masks the supplicant", which is
# broader than the incident and forbade the fix below.
check "selecting NetworkManager never masks the supplicant service" \
	"$(count networkmanager 'mask wpa_supplicant')" "0"
check "and gives it back unmasked, enabled and started" \
	"$(count networkmanager 'unmask wpa_supplicant.service')" "1"
check "and none unmasks it, which is how a broken machine recovers" \
	"$(count none 'unmask wpa_supplicant.service')" "1"

# **Selecting netcfgd must mask it, and a stop is not enough.**
# `wpa_supplicant.service` is D-Bus activatable, so `disable` governs boot and
# nothing else: any client asking for `fi.w1.wpa_supplicant1` starts it again.
# `netcfgd-exclusive.conf` conflicts with that unit and `Conflicts=` is
# symmetric, so the revived supplicant does not merely contend for the radio,
# it stops netcfgd -- measured, thirteen seconds after netcfgd started.
check "selecting netcfgd masks the supplicant, which a stop cannot hold down" \
	"$(count netcfgd 'mask wpa_supplicant.service')" "1"
check "and ModemManager, which returns the same way" \
	"$(count netcfgd 'mask ModemManager.service')" "1"
check "while none puts ModemManager back too" \
	"$(count none 'unmask ModemManager.service')" "1"

# The half that must still happen, or the checks above pass by doing nothing.
check "selecting netcfgd masks NetworkManager" \
	"$(count netcfgd 'mask NetworkManager.service')" "1"
check "selecting NetworkManager does not mask NetworkManager" \
	"$(count networkmanager 'mask NetworkManager.service')" "0"
check "and gives NetworkManager the supplicant it needs" \
	"$(count networkmanager 'start wpa_supplicant.service')" "1"

# **networkd taken over as the links stand** (10.995): its socket stopped first,
# so nothing starts it again, then the service ended by SIGKILL with no restart,
# and not left `failed` -- the first three calls; standing it down afterwards
# stops both again, which is nothing to a stopped unit. Its own run, `--keep-up` given, rather than whatever a
# mounted network filesystem on the host decides.
SEL_LOG="$work/networkd.log"; export SEL_LOG
: > "$SEL_LOG"
unshare -rmn sh -c '
	mount -t tmpfs tmpfs /run
	mount -t tmpfs tmpfs /var/lib
	mkdir -p /run/systemd/system
	PATH="$1/bin:$PATH" sh "$2" --no-wait --keep-up netcfgd > /dev/null 2>&1 || true
' sh "$work" "$select_sh" 2>/dev/null || true
order=$(grep -n -E '^stop systemd-networkd.(socket|service)$|^reset-failed systemd-networkd.service$' \
	"$work/networkd.log" | cut -d: -f2 | head -n 3 | tr '\n' ',')
check "networkd: its socket is stopped, then it is, then it is not called failed" \
	"$order" "stop systemd-networkd.socket,stop systemd-networkd.service,reset-failed systemd-networkd.service,"
check "  and it was stopped by SIGKILL, with no restart" \
	"$(grep -c '^dropin systemd-networkd.service: \[Service\] KillSignal=SIGKILL SendSIGKILL=no Restart=no' "$work/networkd.log")" "1"

# A resolver is not a network manager. Masking it broke `dns_mode = resolved`,
# which is the arrangement 0007 recommends.
check "no selection masks systemd-resolved" \
	"$(count netcfgd 'mask systemd-resolved')" "0"

# **The kill path fires, and only inside the namespace.** Two things at once:
# that `stand_down` reaches a supplicant another manager left behind, and that
# it reaches *this* one -- the decoy started inside the namespace -- rather than
# whatever the host is running. Before the `-n`, this test signalled the real
# supplicant on the machine running it.
#
# Read from the switcher's own stdout and not from the `systemctl` log: the
# stub records unit arguments, and the kill path never goes near systemctl.
# The first version of this check grepped the wrong file, could only ever read
# zero, and asserted zero -- passing by doing nothing, which is the shape every
# other check here exists to avoid.
check "selecting netcfgd signals a supplicant left behind in our namespace" \
	"$(grep -c 'terminating wpa_supplicant' "$work/netcfgd.out" 2>/dev/null || true)" "1"

# **And it takes the right one.** Selecting netcfgd stands the other managers
# down, so their supplicant goes and netcfgd's own must not -- netcfgd is about
# to use it. One decoy could not tell this from a sweep that kills whatever it
# finds.
check "and leaves netcfgd's own supplicant alone" \
	"$(grep -c ours "$work/netcfgd.alive" 2>/dev/null || true)" "1"
check "while the other manager's is gone" \
	"$(grep -c theirs "$work/netcfgd.alive" 2>/dev/null || true)" "0"

# **The other direction, which is what a machine is left with after switching
# away.** `stand_down netcfgd` had no `children_of` arm at all, so netcfgd's
# supplicant and DHCP clients survived every selection -- `KillMode=process`
# keeps them alive across the stop on purpose, and nothing else was ever going
# to collect them.
check "selecting NetworkManager sweeps netcfgd's own backends" \
	"$(grep -c ours "$work/networkmanager.alive" 2>/dev/null || true)" "0"

# **`none` is prerm's, and it used to stop nothing while saying otherwise.**
# Reported: "I STILL had to kill orphaned dhcpcd and wpa_supplicant after
# running the script to switch to none."
check "none stops netcfgd's own backends" \
	"$(grep -c ours "$work/none.alive" 2>/dev/null || true)" "0"
# And does not reach for anybody else's: an operator removing netcfgd over a
# NetworkManager connection keeps it.
check "and leaves another manager's supplicant running" \
	"$(grep -c theirs "$work/none.alive" 2>/dev/null || true)" "1"

# **dhcpcd, which no argv sweep can reach.** It calls `setproctitle`, so its
# command line reads `dhcpcd: wlp0s20f3 [ip4]` with netcfgd's marker gone -- and
# a sweep that cannot answer returns "not netcfgd's", which had
# `netcfgd_select.sh netcfgd` proposing to kill the client netcfgd had just
# started. It is stopped from netcfgd's own bookkeeping instead, with dhcpcd's
# own verb, and the family flag matters: a client started with `-4` writes
# `<iface>-4.pid`, and a bare `-k` finds nothing and exits 1 (0070).
check "standing netcfgd down stops the dhcpcd it started" \
	"$(count networkmanager 'dhcpcd -4 -k probe0')" "1"
check "and the DHCPv6 one, by the family it was started with" \
	"$(count networkmanager 'dhcpcd -6 -k probe1')" "1"
check "none stops them too, which is what prerm needs" \
	"$(count none 'dhcpcd -4 -k probe0')" "1"

# **The half that matters most: selecting netcfgd must not stop netcfgd's own
# client.** `stand_down` runs for every manager except the target, so
# `sweep_children netcfgd` is never reached here -- and this is the assertion
# that fails if dhcpcd is ever put back into `children_of`.
check "selecting netcfgd stops no dhcpcd of its own" \
	"$(count netcfgd 'dhcpcd -')" "0"
# And the other route to the same harm: putting `dhcpcd` back into
# `children_of` makes the argv sweep signal it as some other manager's
# leftover. Read from the switcher's own stdout, where that sweep reports.
check "and signals none as another manager's leftover either" \
	"$(grep -c 'terminating dhcpcd' "$work/netcfgd.out" 2>/dev/null || true)" "0"

# `none` is postrm's, and a machine that cannot start anything is the outcome
# 0145 records.
check "none masks nothing at all" "$(count none 'mask ')" "0"

# --------------------------------------------- does it say whether it worked
#
# The switcher used to end by announcing success the moment the last
# `systemctl start` returned, which is a statement about a unit and not about
# the network. Measured on the reporting machine: selecting NetworkManager
# printed "networkmanager is now this machine's network daemon" and the machine
# then spent **13 minutes with no default route**, until somebody ran nmtui.
# The manager was running the whole time; it was waiting for a secret agent it
# could not ask for, and nothing said so.
#
# A fresh network namespace is the ideal place to check this, having exactly no
# default route until one is put there. Both directions, because a confirmation
# that cannot pass is as useless as one that cannot fail.
confirm_out=$work/confirm.out
unshare -rmn sh -c '
	set -eu
	work=$1; sel=$2
	# The switcher empties /run/network/ifstate where a network filesystem is
	# mounted, and a namespace of mounts still shows the host its own files.
	mount -t tmpfs tmpfs /run
	mount -t tmpfs tmpfs /var/lib
	mkdir -p "$work/bin"
	printf "%s\n" "#!/bin/sh" "exit 0" > "$work/bin/systemctl"
	chmod +x "$work/bin/systemctl"
	PATH="$work/bin:$PATH"; export PATH

	# Offline: the namespace has lo, down, and no routes at all.
	sh "$sel" --wait-online=1 netcfgd > "$work/confirm.offline" 2>&1 && echo "EXIT=0" >> "$work/confirm.offline" || echo "EXIT=$?" >> "$work/confirm.offline"

	# Online: a default route through loopback is a real default route, which
	# is all this check claims to read.
	ip link set lo up
	ip route add default dev lo
	# By a device the configuration does not name it is what ran before that
	# left it (10.967), and here no daemon runs to say what it names.
	sh "$sel" --wait-online=1 netcfgd > "$work/confirm.stray" 2>&1 && echo "EXIT=0" >> "$work/confirm.stray" || echo "EXIT=$?" >> "$work/confirm.stray"
	mkdir -p /run/netcfgd/desired && echo "{}" > /run/netcfgd/desired/lo.json
	sh "$sel" --wait-online=1 netcfgd > "$work/confirm.online" 2>&1 && echo "EXIT=0" >> "$work/confirm.online" || echo "EXIT=$?" >> "$work/confirm.online"
' sh "$work" "$select_sh" > "$confirm_out" 2>&1 || true

check "with no default route it does not claim to have succeeded" \
	"$(grep -c "is now this machine.s network daemon" "$work/confirm.offline" 2>/dev/null || true)" "0"
check "it says the network is not up" \
	"$(grep -c 'the network is not up' "$work/confirm.offline" 2>/dev/null || true)" "1"
check "and it fails, so a script calling it can tell" \
	"$(grep -c '^EXIT=1' "$work/confirm.offline" 2>/dev/null || true)" "1"
# The other side. Without this the two checks above pass with the
# confirmation hard-wired to fail, which would be a switcher that never works.
check "a default route by a device netcfgd is not told of is not its success" \
	"$(grep -c "which the configuration does not name" "$work/confirm.stray")$(grep "^EXIT=" "$work/confirm.stray")" "1EXIT=1"
check "with a default route it does claim to have succeeded" \
	"$(grep -c "is now this machine.s network daemon" "$work/confirm.online" 2>/dev/null || true)" "1"
check "and it succeeds" \
	"$(grep -c '^EXIT=0' "$work/confirm.online" 2>/dev/null || true)" "1"
# And the escape hatch the harness above depends on.
check "--no-wait skips the check entirely" \
	"$(grep -c "is now this machine.s network daemon" "$work/netcfgd.out" 2>/dev/null || true)" "1"

# **And with no systemd at all**, which is what ml350g6-01 runs -- Devuan,
# sysvinit (10.842). Before, the switcher only *stopped* a rival there: no
# `update-rc.d disable`, so connman and ifupdown came back at the next boot
# beside netcfgd; ifupdown was looked for as /etc/init.d/ifupdown where Debian
# names it `networking`; and netcfgd itself was started and never enabled, so
# it did not start at the next boot at all -- while the postinst said the
# others were disabled.
#
# A tmpfs over /etc/init.d holds stub scripts that record what they were asked,
# and stubs for update-rc.d (and, in the second pass, OpenRC's two commands).
# /run is a fresh tmpfs with no /run/systemd/system, which is what the script
# reads as "not systemd".
mkdir -p "$work/sysv-bin"
cat > "$work/sysv-bin/update-rc.d" <<'STUB'
#!/bin/sh
echo "update-rc.d $*" >> "$SEL_LOG"
STUB
chmod +x "$work/sysv-bin/update-rc.d"
mkdir -p "$work/openrc-bin"
# Debian's connman script links /etc/resolv.conf to ConnMan's file whatever it
# is asked, `stop` and `zap` included (10.993); this one does where a test has
# given it the file.
cat > "$work/openrc-bin/rc-service" <<'STUB'
#!/bin/sh
echo "rc-service $*" >> "$SEL_LOG"
if [ "$1" = connman ] && [ -n "${SEL_CONNMAN_FILE:-}" ]; then
	ln -sfn "$SEL_CONNMAN_FILE" "$NCFG_RESOLV_CONF"
	echo "connman's file at $2: $(grep -h '^nameserver' "$SEL_CONNMAN_FILE" | tr '\n' ' ')" >> "$SEL_LOG"
fi
STUB
# `show -v` answers as a Devuan box with OpenRC does: Debian's `networking`
# says `Default-Start: S`, so OpenRC has it in `boot`, the rest in
# `default`. The switcher once deleted from `default` only, and ifupdown
# stayed enabled (project.md 10.886).
cat > "$work/openrc-bin/rc-update" <<'STUB'
#!/bin/sh
if [ "${1:-}" = show ]; then
	printf '%s\n' '          connman | default' '       networking | boot' \
		'  network-manager | default' '           dhcpcd | default' '      netcfgd-nm |'
	exit 0
fi
echo "rc-update $*" >> "$SEL_LOG"
STUB
chmod +x "$work/openrc-bin/rc-service" "$work/openrc-bin/rc-update"
# connmanctl as a desktop on a cable answers it: eth0 up with its servers, and
# a spare port with a cable and no DHCP, which ConnMan gave a link-local
# address and a default route.
mkdir -p "$work/bin"
cat > "$work/bin/connmanctl" <<'STUB'
#!/bin/sh
case "${1:-} ${2:-}" in
'services ')
	printf '%s\n' '*AO Wired                ethernet_1cc1def05e4a_cable' \
		'*AR Wired                ethernet_52540000aaaa_cable' \
		'*   Wired                ethernet_506b4b4f6ad2_cable'
	;;
'services ethernet_1cc1def05e4a_cable')
	printf '%s\n' '  Nameservers = [ 10.0.0.1, 10.0.0.2 ]' '  Nameservers.Configuration = [  ]' \
		'  Domains = [ vibes.se ]' \
		'  Ethernet = [ Method=auto, Interface=eth0, Address=1C:C1:DE:F0:5E:4A, MTU=1500 ]'
	;;
'services ethernet_52540000aaaa_cable')
	printf '%s\n' '  Nameservers = [ 192.0.2.53 ]' \
		'  Ethernet = [ Method=auto, Interface=eth1, Address=52:54:00:00:AA:AA, MTU=1500 ]'
	;;
disconnect*) echo "connmanctl $*" >> "$SEL_LOG" ;;
esac
STUB
chmod +x "$work/bin/connmanctl"
sysv_run() {
	# $1 the log's name, $2 `sysv` or `openrc` -- whether OpenRC is running --
	# and $3.. the targets in order. Both sets of stubs are always on PATH, so
	# the host's real update-rc.d or rc-update is never what gets called.
	log=$1 rc=$2
	shift 2
	SEL_LOG="$work/$log.log"; export SEL_LOG
	: > "$SEL_LOG"
	# **A process table of its own** (`-pf --mount-proc`): the switcher ends a
	# running connmand by name where it keeps the links (10.993), and on a
	# desktop with ConnMan and a mounted NAS the host's own was what it found.
	unshare -rmnpf --mount-proc sh -c '
		set -eu
		work=$1; sel=$2; rc=$3
		shift 3
		mount -t tmpfs tmpfs /run
		# Where the switcher keeps what netcfgd replaced (10.966).
		mount -t tmpfs tmpfs /var/lib
		mount -t tmpfs tmpfs /etc/init.d
		# OpenRC is told apart by its running, not by its being installed.
		if [ "$rc" = openrc ]; then
			mkdir -p /run/openrc
		fi
		for script in netcfgd netcfgd-nm netcfgd-wait-online connman networking network-manager dhcpcd; do
			printf "#!/bin/sh\necho \"init %s \$*\" >> \"\$SEL_LOG\"\n" "$script" > "/etc/init.d/$script"
			chmod +x "/etc/init.d/$script"
		done
		# The headers the switcher reads for an OpenRC runlevel, as the
		# packages write them: rcS for the three that bring the network up.
		for script in netcfgd netcfgd-wait-online networking; do
			echo "# Default-Start:     S" >> "/etc/init.d/$script"
		done
		echo "# Default-Start:     2 3 4 5" >> /etc/init.d/network-manager
		export PATH="$work/sysv-bin:$work/openrc-bin:$work/bin:$PATH"
		# ConnMan running, its proxy in resolv.conf (10.993): a stand-in
		# connmand to be ended, and the file the switcher writes is this test file.
		if [ -n "${SEL_CONNMAND:-}" ]; then
			mkdir -p "$work/connman" "$work/etc"
			echo "nameserver 127.0.0.1" > "$work/connman/resolv.conf"
			ln -sfn "$work/connman/resolv.conf" "$work/etc/resolv.conf"
			NCFG_RESOLV_CONF=$work/etc/resolv.conf; export NCFG_RESOLV_CONF
			SEL_CONNMAN_FILE=$work/connman/resolv.conf; export SEL_CONNMAN_FILE
			mkdir -p "$work/conf/conf.d"
			printf "interface eth0 {\n\tconfig = \"dhcp\"\n}\n" > "$work/conf/conf.d/interface-eth0.conf"
			NCFG_CONFIG_DIR=$work/conf; export NCFG_CONFIG_DIR
			printf "%s\n" "#!/bin/sh" "trap \"echo connmand ended by TERM >> \$SEL_LOG; exit 0\" TERM" \
				"sleep 300 & wait" > "$work/connmand"
			chmod +x "$work/connmand"
			"$work/connmand" &
			sleep 0.2
		fi
		for target in "$@"; do
			echo "== $target" >> "$SEL_LOG"
			# shellcheck disable=SC2086 # options, or none
			sh "$sel" --no-wait ${SEL_OPTIONS:-} "$target" > /dev/null 2>&1 || true
			if [ -n "${SEL_CONNMAND:-}" ]; then
				echo "connmand $(pgrep -xc connmand || true)" >> "$SEL_LOG"
				if [ -L "$work/etc/resolv.conf" ]; then
					echo "resolv link $(readlink "$work/etc/resolv.conf")" >> "$SEL_LOG"
				else
					sed "s/^/resolv /" "$work/etc/resolv.conf" >> "$SEL_LOG"
				fi
			fi
		done
		# For a watcher a switch left behind, which this namespace would end.
		[ -z "${SEL_WAIT:-}" ] || sleep "$SEL_WAIT"
	' sh "$work" "$select_sh" "$rc" "$@" 2>/dev/null || true
}
# Lines of one selection's section of the log.
section() { sed -n "/^== $2\$/,/^== /p" "$work/$1.log" | grep -c "^$3\$" || true; }

# **Only where /etc/init.d exists** to mount a tmpfs over: an Alpine image
# without OpenRC has none, and there the namespace died on the mount and every
# check below read zero -- eighteen failures about a switcher that never ran
# (live-alpine, 10.865). A machine with no init scripts has nothing for these
# passes to say about it.
if [ ! -d /etc/init.d ]; then
	echo "select.sh: no /etc/init.d here, so the sysvinit and OpenRC passes are not run"
else
# Run with OpenRC's commands on PATH as well, because installed is not running:
# ml350g6-01 has `rc-update` and boots by OpenRC, and a sysv-rc machine with the
# package beside it would otherwise be switched in runlevels nothing reads.
sysv_run sysv sysv netcfgd networkmanager none
check "sysvinit with rc-update installed and OpenRC not running uses update-rc.d" \
	"$(grep -c '^rc-' "$work/sysv.log" || true)" "0"
{
	check "sysvinit: selecting netcfgd stops connman" "$(section sysv netcfgd 'init connman stop')" "1"
	check "and keeps it from starting at the next boot" \
		"$(section sysv netcfgd 'update-rc.d connman disable')" "1"
	check "ifupdown is the script Debian names networking, and it is stopped" \
		"$(section sysv netcfgd 'init networking stop')" "1"
	check "and disabled" "$(section sysv netcfgd 'update-rc.d networking disable')" "1"
	check "NetworkManager is Debian's network-manager, and is disabled" \
		"$(section sysv netcfgd 'update-rc.d network-manager disable')" "1"
	check "a dhcpcd service is a rival to netcfgd's clients, and is disabled" \
		"$(section sysv netcfgd 'update-rc.d dhcpcd disable')" "1"
	check "netcfgd gets its boot links" "$(section sysv netcfgd 'update-rc.d netcfgd defaults')" "1"
	check "is enabled, in case an earlier switch disabled it" \
		"$(section sysv netcfgd 'update-rc.d netcfgd enable')" "1"
	check "and is started" "$(section sysv netcfgd 'init netcfgd start')" "1"
	check "while its NetworkManager shim is not switched on" \
		"$(section sysv netcfgd 'init netcfgd-nm start')" "0"
	check "netcfgd-wait-online gets its boot links, to mount the network filesystems" \
		"$(section sysv netcfgd 'update-rc.d netcfgd-wait-online defaults')" "1"
	check "and is not started, which would hold the switch until online" \
		"$(section sysv netcfgd 'init netcfgd-wait-online start')" "0"
	check "selecting NetworkManager disables netcfgd" \
		"$(section sysv networkmanager 'update-rc.d netcfgd disable')" "1"
	check "and its shim" "$(section sysv networkmanager 'update-rc.d netcfgd-nm disable')" "1"
	check "and its wait-online" \
		"$(section sysv networkmanager 'update-rc.d netcfgd-wait-online disable')" "1"
	check "and enables network-manager" \
		"$(section sysv networkmanager 'update-rc.d network-manager enable')" "1"
	check "and starts it" "$(section sysv networkmanager 'init network-manager start')" "1"
	check "none stops netcfgd, which is what prerm needs" "$(section sysv none 'init netcfgd stop')" "1"
	check "and enables nothing" "$(sed -n '/^== none$/,$p' "$work/sysv.log" | grep -c ' enable$' || true)" "0"
}
sysv_run openrc openrc netcfgd
check "OpenRC: selecting netcfgd takes connman out of the default runlevel" \
	"$(section openrc netcfgd 'rc-update del connman default')" "1"
check "and ifupdown by its script name, networking, from boot where it is" \
	"$(section openrc netcfgd 'rc-update del networking boot')" "1"
check "and puts netcfgd in it, where its Default-Start: S belongs (10.890)" \
	"$(section openrc netcfgd 'rc-update add netcfgd boot')" "1"
check "and its wait-online beside it" \
	"$(section openrc netcfgd 'rc-update add netcfgd-wait-online boot')" "1"
check "and starts it" "$(section openrc netcfgd 'rc-service netcfgd start')" "1"
# The way back is the set that was replaced, not one manager named for it.
sysv_run back openrc netcfgd back
check "back stops netcfgd" "$(section back back 'rc-service netcfgd stop')" "1"
check "and starts ifupdown again" "$(section back back 'rc-service networking start')" "1"
check "and connman beside it, which ran too" "$(section back back 'rc-service connman start')" "1"
check "and puts ifupdown back where it starts" "$(section back back 'rc-update add networking boot')" "1"
check "and a dhcpcd service only enabled, since nothing says it ran" \
	"$(section back back 'rc-update add dhcpcd default') $(section back back 'rc-service dhcpcd start')" "1 0"
sysv_run noback openrc netcfgd networkmanager back
check "choosing another manager is a choice: back leads nowhere after it" \
	"$(section noback back 'rc-service .* start')" "0"
check "and touches no sysv-rc link while OpenRC runs" "$(grep -c '^update-rc.d' "$work/openrc.log" || true)" "0"
# ConnMan, taken over as the links stand (10.993): stopped the ordinary way it
# takes its devices down, and its proxy goes with it.
SEL_CONNMAND=1 SEL_OPTIONS=--keep-up sysv_run connman openrc netcfgd back
check "keeping the links: ConnMan is ended by SIGKILL, which it cannot act on" \
	"$(section connman netcfgd 'connmand 0') $(section connman netcfgd 'connmand ended by TERM')" "1 0"
check "and OpenRC is told it was meant" "$(section connman netcfgd 'rc-service connman zap')" "1"
check "and ConnMan gives back a port the configuration does not name, first" \
	"$(section connman netcfgd 'connmanctl disconnect ethernet_52540000aaaa_cable') $(section connman netcfgd 'connmanctl disconnect ethernet_1cc1def05e4a_cable')" "1 0"
check "and the names are ConnMan's for the ports netcfgd keeps" \
	"$(section connman netcfgd 'resolv nameserver 192.0.2.53')" "0"
check "and they go where ConnMan sent them, after its script last ran" \
	"$(section connman netcfgd 'resolv nameserver 10.0.0.1') $(section connman netcfgd 'resolv nameserver 10.0.0.2') $(section connman netcfgd 'resolv search vibes.se')" "1 1 1"
check "and while its script still runs, what it links to names the servers" \
	"$(section connman netcfgd "connman's file at stop: nameserver 10.0.0.1 nameserver 10.0.0.2 ")" "1"
check "and back puts ConnMan's file back" \
	"$(section connman back "resolv link $work/connman/resolv.conf")" "1"
# A timeout with a revert, off OpenWrt too (10.993): unconfirmed, the switch is
# undone by `back`; confirmed in time, it stays.
SEL_OPTIONS=--confirm=2 SEL_WAIT=5 sysv_run unconfirmed openrc netcfgd
check "--confirm=N: unconfirmed, what ran before is started again" \
	"$(grep -c '^rc-service networking start$' "$work/unconfirmed.log" || true)" "1"
SEL_OPTIONS=--confirm=2 SEL_WAIT=5 sysv_run confirmed openrc netcfgd confirm
check "--confirm=N: confirmed in time, it stays" \
	"$(grep -c '^rc-service networking start$' "$work/confirmed.log" || true)" "0"
fi

echo
if [ "$failures" -eq 0 ]; then
	echo "select.sh: all checks passed"
else
	echo "select.sh: $failures check(s) failed"
	exit 1
fi
