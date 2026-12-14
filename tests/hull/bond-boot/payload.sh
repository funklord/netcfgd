#!/bin/sh
# A bond netcfgd makes in a kernel that has not loaded bonding yet (10.1039).
#
# Asserted:
#   - bonding is not loaded before the apply, so the module's own bond0 is
#     what the create meets -- otherwise this proves nothing;
#   - the apply took the module's own bond0 on, in netcfgd's words -- which
#     is also the proof the module made one (max_bonds is not in sysfs);
#   - bond0 runs active-backup with eth1 as its primary, eth1 in use;
#   - a second plan has nothing to do.
#
# Always exits 0 and reports through /verdict/bond-boot.
#
# HOW IT STOPS: no loops; each ncfg call is under `timeout 60`, and the machine
# takes everything with it when it ends.
set -u
PATH=/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/bin
export PATH
out=/verdict/bond-boot
: > "$out"
say() { echo "$*" >> "$out"; echo "bond-boot: $*"; }
failed=0
check() { # $1 what, $2 actual, $3 expected
	if [ "$2" = "$3" ]; then
		say "ok   $1"
	else
		say "FAIL $1 -- expected '$3', got '$2'"
		failed=1
	fi
}
mount -t tmpfs -o size=16m tmpfs /tmp 2>/dev/null
work=/tmp/bond-boot
mkdir -p "$work/etc" "$work/run"
export NCFG_CONFIG_DIR="$work/etc" NCFG_RUN_DIR="$work/run"
ncfg=/repo/c/ncfg
if [ ! -x "$ncfg" ]; then
	say "VERDICT bad: $ncfg is not built on the host"
	exit 0
fi
if [ ! -e /sys/class/net/eth1 ]; then
	say "VERDICT bad: no eth1: $(ls /sys/class/net | tr '\n' ' ')"
	exit 0
fi
check "bonding is not loaded before the apply" "$(test -d /sys/module/bonding && echo loaded || echo absent)" "absent"
ip link add bbd0 type dummy

cat > "$work/etc/netcfgd.conf" <<'CONF'
device bond0 {
	bond {
		members = ["eth1", "bbd0"]
		mode    = "active-backup"
		miimon  = 100
		primary = "eth1"
	}
}
interface bond0 { config = "10.78.0.2/24" }
CONF

timeout 60 "$ncfg" apply > "$work/apply.log" 2>&1
if grep -q 'taken on and set as configured' "$work/apply.log"; then
	say "ok   the apply took the module's bond0 on"
else
	say "FAIL the apply did not say it took bond0 on: $(tr '\n' ' ' < "$work/apply.log" | cut -c1-600)"
	failed=1
fi
mode=$(sed -n 's/^Bonding Mode: //p' /proc/net/bonding/bond0 2>&1)
check "bond0 runs active-backup" "$mode" "fault-tolerance (active-backup)"
check "with eth1 its primary" "$(sed -n 's/^Primary Slave: \([^ ]*\).*/\1/p' /proc/net/bonding/bond0 2>&1)" "eth1"
check "and eth1 in use" "$(sed -n 's/^Currently Active Slave: //p' /proc/net/bonding/bond0 2>&1)" "eth1"
again=$(timeout 60 "$ncfg" plan 2>&1)
case "$again" in
*"nothing to do"*) say "ok   a second plan has nothing to do" ;;
*) say "FAIL a second plan: $(echo "$again" | tr '\n' ' ' | cut -c1-400)"; failed=1 ;;
esac

if [ "$failed" -eq 0 ]; then
	say "VERDICT ok"
else
	say "VERDICT bad"
fi
exit 0
