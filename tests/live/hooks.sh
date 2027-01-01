#!/bin/sh
# Hooks against a real kernel: materialised, hashed, and actually run.
#
# The fixture harness asserts what the *plan* says about a hook. What it cannot
# assert is that the script exists on disk with the name the config gave it, that
# it is executable, that the hash check passes against the file netcfgd itself
# wrote, and that the phase ordering holds when the actions really run -- four
# things that all live between the compiler and the executor.
#
# The down phases are the reason this exists now: `down` and `post_down` were
# recognised and never run until decision 0063, and the ordering that makes them
# useful is not the obvious one. Teardown is the *last* thing in a plan, so a
# `down` hook fires while the interface still has its addresses -- which is what
# lets it unmount a share or stop a service that is using them. This checks that
# by having the hook look.
#
# Runs under `unshare -rn`: it creates a dummy interface and brings it down, and
# makes a mount namespace of its own for the reason below.
#
# WHY /run IS MOUNTED noexec HERE
#   A hook body written inline in the configuration is materialised into
#   `<run>/hooks/` at mode 0700 and executed directly. systemd mounts /run
#   `nosuid,nodev,noexec` -- its own default since v256 -- so on a real machine
#   every one of those answers EACCES on exec, and no `pre_up`, `post_up`,
#   `pre_down` or `post_down` runs at all. That went unnoticed for as long as it
#   existed because this script pointed `NCFG_RUN_DIR` at /tmp, where execution
#   is permitted and the fault cannot occur.
#
#   So the run directory is under a /run mounted the way a real machine mounts
#   it, and `/run/netcfgd` is bind-mounted `exec` over itself -- which is what
#   `ExecPaths=/run/netcfgd` in the unit does, and the closest a script outside
#   systemd can come to imposing it. The control at the end drives a run
#   directory without that grant and requires the hook *not* to run, so the
#   grant is shown to be load-bearing rather than assumed.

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
		echo "hooks.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "hooks.sh: skipping: $1"
	exit 0
}

command -v ip >/dev/null 2>&1 || skip "no ip(8)"
[ -x "$build/ncfg" ] || skip "ncfg is not built"

# **A mount namespace, made here rather than asked of the caller.** The Makefile
# runs this under `unshare -rn`, which is user and network and no mount -- and a
# developer runs it bare. Re-exec'ing once covers both, and the guard variable
# is what stops it recursing.
if [ -z "${NCFG_HOOKS_NS:-}" ]; then
	NCFG_HOOKS_NS=1
	export NCFG_HOOKS_NS
	if unshare -m true 2>/dev/null; then
		exec unshare -m -- sh "$0" "$@"
	fi
	skip "no mount namespace, so /run cannot be given the flags a real machine has"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-hooks.XXXXXX")
# Not the home of whoever runs this: their own node would be served beside.
export HOME="$work/home"
mkdir -p "$HOME"
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT PIPE TERM
mkdir -p "$work/etc"

# The flags a real machine has. `nosuid,nodev` come along because systemd sets
# them too and a fixture that differs from the thing it models is how this fault
# survived in the first place.
mount -t tmpfs -o nosuid,nodev,noexec tmpfs /run ||
	skip "cannot put a tmpfs over /run"
mkdir -p /run/netcfgd
# `ExecPaths=/run/netcfgd`, as close as a script can come to it: a bind mount of
# the directory over itself, remounted `exec`. systemd does the same thing.
mount --bind /run/netcfgd /run/netcfgd || skip "cannot bind netcfgd's run directory"
mount -o remount,bind,exec /run/netcfgd || skip "cannot permit execution under it"

export NCFG_CONFIG_DIR="$work/etc"
export NCFG_RUN_DIR=/run/netcfgd
# The dhcpcd hook, from this tree rather than from an install, exactly as
# `dhcpcd.sh` does it. The `lease` section below asks for `Dhcp4`, and since
# 0178 netcfgd refuses to start a client when its shipped hook is absent --
# correctly, because a lease whose nameservers cannot be reported writes an
# empty resolver. In an uninstalled tree that refusal stopped the apply at
# action 0, so `hook.run` was never attempted and five lease checks failed
# against a product that was doing the right thing. `dhcpcd.sh` was taught this
# path when 0178 landed and this file was not.
export NCFG_DHCPCD_HOOK="$repo/packaging/hooks/dhcpcd-hook"
ncfg="$build/ncfg"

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

# Each hook appends a line saying what it saw, so the file is a transcript of the
# order things happened in -- and of what the interface looked like at the time.
# `ip addr show` inside the hook is the check that matters for `down`: it says
# whether the address was still there when the script ran.
log=$work/transcript
write_config() {
	cat > "$work/etc/netcfgd.conf" <<CONF
device hooked0 {
	kind    = "dummy"
}
interface hooked0 {
	config  = "10.5.0.1/24"
	enabled = $1
	pre_up {
	echo "pre_up up=\$(ip -br link show hooked0 | grep -c UP || true)" >> $log
	echo "pre_up addresses=\$(ip -br addr show hooked0 | grep -c 10.5.0.1 || true)" >> $log
	}
	up {
	echo "up up=\$(ip -br link show hooked0 | grep -c UP || true)" >> $log
	echo "up addresses=\$(ip -br addr show hooked0 | grep -c 10.5.0.1 || true)" >> $log
	echo "up phase=\$NCFG_PHASE iface=\$NCFG_IFACE" >> $log
	}
	post_up {
	echo "post_up addr=\$NCFG_ADDR iface=\$NCFG_IFACE phase=\$NCFG_PHASE" >> $log
	echo "post_up addresses=\$(ip -br addr show hooked0 | grep -c 10.5.0.1 || true)" >> $log
	}
	pre_down {
	echo "pre_down addresses=\$(ip -br addr show hooked0 | grep -c 10.5.0.1 || true)" >> $log
	echo "pre_down up=\$(ip -br link show hooked0 | grep -c UP || true)" >> $log
	}
	down {
	echo "down addresses=\$(ip -br addr show hooked0 | grep -c 10.5.0.1 || true)" >> $log
	echo "down up=\$(ip -br link show hooked0 | grep -c UP || true)" >> $log
	}
	post_down {
	echo "post_down up=\$(ip -br link show hooked0 | grep -c ' UP ' || true)" >> $log
	}
}
CONF
}

write_config true
if ! "$ncfg" apply > "$work/apply.log" 2>&1; then
	if grep -q 'Operation not permitted' "$work/apply.log"; then
		skip "no CAP_NET_ADMIN (run under unshare -rn)"
	fi
	echo "hooks.sh: apply failed" >&2
	cat "$work/apply.log" >&2
	exit 1
fi

# The materialised script, which is the thing the document only references.
hooks=$(find /run/netcfgd/hooks -type f 2>/dev/null | wc -l)
check "every hook is materialised under /run" "$hooks" "6"
for file in /run/netcfgd/hooks/*; do
	[ -x "$file" ] || {
		echo "FAIL a materialised hook is not executable: $file"
		failures=$((failures + 1))
	}
done

# The up half ran, in order, and `post_up` saw the address it was waiting for.
# One line of the two it writes, so this counts runs rather than lines -- which
# it did not when the hook grew a second `echo`.
check "pre_up ran"  "$(grep -c '^pre_up up=' "$log" || true)"  "1"
check "up ran"      "$(grep -c '^up phase=' "$log" || true)" "1"
check "post_up ran" "$(grep -c '^post_up addr=' "$log" || true)" "1"
# The three moments are distinguishable by what each hook could see, which is
# what makes `up` a phase of its own rather than a second name for a neighbour:
# the link is up where `pre_up` found it down, and nothing is addressed yet where
# `post_up` finds the address. Read through netlink rather than /sys, because
# `unshare -rn` keeps the host's sysfs mount and an interface in this namespace
# is not in it -- /sys/class/net/hooked0 does not exist at all here.
check "pre_up ran before the link came up" \
	"$(sed -n 's/^pre_up up=//p' "$log")" "0"
check "and up ran after it, with the link live" \
	"$(sed -n 's/^up up=//p' "$log")" "1"
check "but before anything was addressed" \
	"$(sed -n 's/^up addresses=//p' "$log")" "0"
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
contains "and its environment names the interface and the phase" \
	"$(grep '^post_up addr' "$log")" "iface=hooked0 phase=post_up"
check "and the address was there by then" \
	"$(sed -n 's/^post_up addresses=//p' "$log")" "1"

# Now the half that did not exist before 0063.
: > "$log"
write_config false
plan=$("$ncfg" plan 2>&1 || true)
contains "an interface going down plans its down hook" "$plan" "hooks[down]"
contains "and its post_down hook"                      "$plan" "hooks[post_down]"
"$ncfg" apply > "$work/apply-down.log" 2>&1 || {
	cat "$work/apply-down.log" >&2
	exit 1
}

check "down ran"      "$(grep -c '^down ' "$log" || true)"      "2"
# And the *up* hooks did not, which is the other half of decision 0063: both were
# emitted unconditionally, so this apply used to run `pre_up`, `down`, `post_down`
# and `post_up` -- in that order, on an interface it was taking away.
check "and the up hooks did not run on the way down" \
	"$(grep -c '^pre_up \|^up \|^post_up ' "$log" || true)" "0"
check "pre_down ran" "$(grep -c '^pre_down up=' "$log" || true)" "1"
check "post_down ran" "$(grep -c '^post_down ' "$log" || true)" "1"
# The ordering claim, checked by what each hook could *see* rather than by the
# plan. Teardown is three moments now (0096), and this is what tells them apart:
#
#   pre_down   address there, link up   -- the network still works
#   down       address gone, link up    -- nothing is reachable over it
#   post_down  link down
#
# Until 0096 the first two were one moment and `down` was where `pre_down` is
# here, because netcfgd never removed the addresses at all -- `link.down` flushes
# IPv6 and leaves IPv4 behind, so a disabled interface kept a stale address.
check "the address was still there when pre_down ran" \
	"$(sed -n 's/^pre_down addresses=//p' "$log")" "1"
check "and the link was still up" \
	"$(sed -n 's/^pre_down up=//p' "$log")" "1"
check "the address was gone by the time down ran" \
	"$(sed -n 's/^down addresses=//p' "$log")" "0"
check "and the link was still up then" \
	"$(sed -n 's/^down up=//p' "$log")" "1"
check "while post_down saw it down" \
	"$(sed -n 's/^post_down up=//p' "$log")" "0"
# And the address is gone from the machine afterwards, which is the half that is
# a fix rather than an ordering: the kernel would have left the IPv4 one behind.
check "the disabled interface carries no address of ours" \
	"$(ip -br addr show hooked0 2>/dev/null | grep -c 10.5.0.1 || true)" "0"

# A hook whose file has changed since the compile is not run, and that is a
# failure of the phase rather than a silent skip. `down` is a veto phase, so the
# apply stops -- a `down` script somebody edited under netcfgd is not one netcfgd
# should run while taking an interface away.
#
# **Reaching this needs the daemon and a drift**, which is the finding rather than
# an inconvenience. `ncfg apply` compiles and materialises the hooks microseconds
# before running them, so the hash it checks is of a file it has just written and
# cannot mismatch; and the daemon re-materialises whenever the *config* changes. The
# check therefore only has teeth where the plan comes from a **kernel** change
# against a document compiled earlier -- which is drift, and is exactly the case
# section 2.2 says the hash is for. Decision 0063.
: > "$log"
write_config false
"$build/netcfgd" $daemon_flags --no-apply-on-start > "$work/daemon.log" 2>&1 &
daemon=$!
waited=0
while [ ! -e /run/netcfgd/fuzznet.sock ]; do
	waited=$((waited + 1))
	if [ "$waited" -gt 60 ]; then
		cat "$work/daemon.log" >&2
		echo "hooks.sh: the daemon never started" >&2
		kill "$daemon" 2>/dev/null || true
		exit 1
	fi
	sleep 0.1
done

# The drift: somebody brings the interface up by hand, against a document that says
# it should be down. Now an apply has a `link.down` to plan and a `down` hook to run
# -- with no config change, so the daemon's materialised file is the one it wrote at
# startup and the tampering below survives.
ip link set hooked0 up
for file in /run/netcfgd/hooks/*.down.*; do
	echo "echo tampered >> $log" >> "$file"
done

tamper=$("$ncfg" apply --confirm-within 3 2>&1 || true)
# Before the revert, which undoes everything netcfgd has done including creating
# the interface: the interface is still up, because the veto stopped the apply
# before the `link.down` it was bracketing. A hook that cannot be trusted does not
# get to be the thing that takes an interface away quietly.
still=$(ip -br link show hooked0 2>&1)
"$ncfg" revert >/dev/null 2>&1 || true
kill "$daemon" 2>/dev/null || true
wait "$daemon" 2>/dev/null || true

contains "a tampered down hook is refused by hash" "$tamper" \
	"has changed since the configuration was compiled"
contains "and the transition it bracketed did not happen" "$still" "UP"
check "and the tampered line never ran" "$(grep -c tampered "$log" || true)" "0"

# ---------------------------------------------------------------------------
# The `lease` hook, which fires on an address netcfgd did not install. There is no
# DHCP server here and there does not need to be one: netcfgd never sees the
# protocol (0004), so what it reacts to is the address -- and an address put on the
# interface by something other than netcfgd is exactly what a client leaves behind.
# `ip addr add` is that something, and it is real kernel state rather than a fake.
#
# What this cannot check is a real client's timing, which is why the document says
# the first apply of a fresh interface does not fire it: the client is being started
# in that same plan and the address arrives seconds later.
: > "$log"
cat > "$work/etc/netcfgd.conf" <<CONF
device leased0 {
	kind   = "dummy"
}
interface leased0 {
	# A static address beside the lease, so netcfgd's own address is on the same
	# interface: it sorts *before* the one the client adds, so a comparison that
	# forgot to exclude what netcfgd installed would pick this one and the
	# environment check below would say so. A SLAAC address would be the third case
	# and needs a real router advertisement -- the fixtures cover that one.
	config = "dhcp 10.9.9.9/24"
	on lease {
	echo "lease addr=\$NCFG_ADDR iface=\$NCFG_IFACE phase=\$NCFG_PHASE" >> $log
	}
}
CONF

# A stub client, because what is under test is netcfgd's reaction to the *address*
# and not the protocol -- and because a real dhcpcd could not run here anyway: it
# drops privileges to a user that `unshare -rn` does not have, which is why
# `dhcpcd.sh` makes its own namespaces. The stub shadows a real one where the
# machine has it, and this is the only reason that keeps working. netcfgd runs
# `dhcpcd -b -4 <iface>` and expects it to go into the background; a script that
# exits 0 is a client that got no lease, which is a state a real one passes through.
# The address below is what the client would have installed. Faking the client and
# not the protocol is the same line `fake_supplicant.py` draws.
mkdir -p "$work/bin"
cat > "$work/bin/dhcpcd" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$work/bin/dhcpcd"
PATH="$work/bin:$PATH"
export PATH

ip link add leased0 type dummy
ip link set leased0 up
"$ncfg" apply > "$work/apply-lease.log" 2>&1 || true
check "no lease, no hook" "$(grep -c '^lease ' "$log" || true)" "0"

# What a client does: an address appears that netcfgd did not put there.
ip addr add 192.168.77.5/24 dev leased0
plan=$("$ncfg" plan 2>&1 || true)
contains "an address netcfgd did not install plans the lease hook" "$plan" \
	"hook.run leased0"
contains "and the reason names the address" "$plan" "lease: 192.168.77.5/24"
"$ncfg" apply > "$work/apply-lease2.log" 2>&1 || true
check "the lease hook ran"  "$(grep -c '^lease ' "$log" || true)" "1"
contains "and its environment carries the address" "$(grep '^lease ' "$log")" \
	"addr=192.168.77.5/24 iface=leased0 phase=lease"

# Once per lease, not once per reconcile. This is the check the /run record exists
# for, and the one that fails loudly if the record is not written.
"$ncfg" apply > /dev/null 2>&1 || true
"$ncfg" apply > /dev/null 2>&1 || true
check "and not again on the next two applies" "$(grep -c '^lease ' "$log" || true)" "1"

# And again when the lease moves, which is the other half of "once".
ip addr del 192.168.77.5/24 dev leased0
ip addr add 192.168.77.9/24 dev leased0
"$ncfg" apply > /dev/null 2>&1 || true
check "a changed lease fires it again" "$(grep -c '^lease ' "$log" || true)" "2"
contains "with the new address" "$(tail -1 "$log")" "addr=192.168.77.9/24"

# ---------------------------------------------------------------------------
# The `carrier` hook, on a real carrier. A veth pair is the only device here whose
# carrier can be made to come and go without hardware: the near end has carrier
# exactly while the far end is up, which is a real `IFLA_CARRIER` transition through
# the kernel rather than a flag netcfgd set itself.
: > "$log"
ip link add carr0 type veth peer name carr0p
cat > "$work/etc/netcfgd.conf" <<CONF
device carr0 {
	veth   { peer = "carr0p" }
}
interface carr0 {
	config = "10.7.7.1/24"
	on carrier {
	echo "carrier reason=\$NCFG_REASON iface=\$NCFG_IFACE addresses=\$(ip -br addr show carr0 | grep -c 10.7.7.1 || true)" >> $log
	}
}
CONF

# The far end down, so the near end has no carrier when netcfgd first looks.
ip link set carr0p down
"$ncfg" apply > "$work/apply-carrier.log" 2>&1 || {
	cat "$work/apply-carrier.log" >&2
	exit 1
}
check "the first observation runs the hook once" \
	"$(grep -c '^carrier ' "$log" || true)" "1"
contains "and tells it there is no carrier" "$(grep '^carrier ' "$log")" "reason=down"
check "and it does not fire again on an unchanged cable" \
	"$("$ncfg" apply >/dev/null 2>&1; grep -c '^carrier ' "$log" || true)" "1"

# Plug it in. This is the transition an operator on a laptop notices, and the one no
# other phase reports: `pre_up` ran before there was a cable and `post_up` after the
# addressing, and neither fires when somebody plugs one in.
#
# The address is taken away first, so that the apply below has *both* the addressing
# and the hook in one plan. Without that the address is already on the interface from
# the previous apply, and the ordering claim below cannot fail however the hook is
# emitted -- which is exactly what happened when this was written the obvious way.
: > "$log"
ip addr del 10.7.7.1/24 dev carr0
ip link set carr0p up
"$ncfg" apply > "$work/apply-carrier2.log" 2>&1 || {
	cat "$work/apply-carrier2.log" >&2
	exit 1
}
contains "the same apply adds the address back" "$(cat "$work/apply-carrier2.log")" \
	"addr.add carr0"
check "plugging in runs it"   "$(grep -c '^carrier ' "$log" || true)" "1"
contains "with the direction" "$(grep '^carrier ' "$log")" "reason=up"
# Gained runs after the addressing, so a script that connects somewhere can.
check "and the address was there by then" \
	"$(sed -n 's/.*addresses=//p' "$log")" "1"

# Pull it out again, and the script still sees the address: lost fires before the
# teardown that withdraws anything.
: > "$log"
ip link set carr0p down
"$ncfg" apply > "$work/apply-carrier3.log" 2>&1 || {
	cat "$work/apply-carrier3.log" >&2
	exit 1
}
check "unplugging runs it"    "$(grep -c '^carrier ' "$log" || true)" "1"
contains "with the direction" "$(grep '^carrier ' "$log")" "reason=down"
check "and the address was still there when it ran" \
	"$(sed -n 's/.*addresses=//p' "$log")" "1"

# ------------------------------------------------- the grant is load-bearing

# **Everything above passed under a `noexec` /run, which proves nothing on its
# own** -- not until the same run is shown to fail without the exec grant. A
# fixture that models the hazard and then quietly removes it is how this fault
# lived for as long as it did.
#
# Same tmpfs, same flags, a run directory with no bind mount over it. netcfgd
# materialises the hook there exactly as before and the kernel refuses to
# execute it, which is what a real machine did on every apply.
mkdir -p /run/netcfgd-nogrant "$work/etc2"
controllog=$work/control-transcript
: > "$controllog"
cat > "$work/etc2/netcfgd.conf" <<CONF
device nogrant0 {
	kind    = "dummy"
}
interface nogrant0 {
	config  = "10.6.0.1/24"
	enabled = true
	pre_up {
	echo ran >> $controllog
	}
}
CONF
NCFG_CONFIG_DIR="$work/etc2" NCFG_RUN_DIR=/run/netcfgd-nogrant \
	"$ncfg" apply > "$work/nogrant.log" 2>&1 || true

check "without the exec grant the hook is materialised" \
	"$(find /run/netcfgd-nogrant/hooks -type f 2>/dev/null | wc -l)" "1"
check "and does not run, which is what a real machine did on every apply" \
	"$(grep -c '^ran' "$controllog" 2>/dev/null || true)" "0"
# Loudly, unlike the DHCP hook: netcfgd spawns this one itself, so it sees the
# refusal rather than losing it in another daemon's log.
# Loudly, unlike the DHCP hook: netcfgd spawns this one itself, so it sees the
# refusal rather than losing it in another daemon's log.
contains "and netcfgd names the file and the reason" \
	"$(cat "$work/nogrant.log")" "Permission denied"
contains "rather than reporting the hook as run" \
	"$(cat "$work/nogrant.log")" "could not run /run/netcfgd-nogrant/hooks/"
# **And this is what it cost a machine.** `pre_up` is a veto phase, so the
# actions behind it do not run: the interface never comes up and never gets its
# address. Every interface carrying a hook was in this state on any machine
# whose /run is noexec, which is the default.
contains "and the actions behind the veto are skipped, so the link stays down" \
	"$(cat "$work/nogrant.log")" "skip link.up nogrant0"

echo
if [ "$failures" -eq 0 ]; then
	echo "hooks.sh: all checks passed"
else
	echo "hooks.sh: $failures failed"
	exit 1
fi
