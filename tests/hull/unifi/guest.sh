#!/bin/sh
# The machine's workload, started beside systemd as PID 1: wait for the boot
# to settle, say so in /out/booted, then hold the machine up for run.sh to
# drive with `hull exec` -- until /out/stop appears or HOLD seconds pass,
# whichever is first, so a machine nobody stops still ends.
set -u
HOLD=${HOLD:-21600}
out=/out
rm -f $out/booted $out/stop

start=$(cut -d. -f1 /proc/uptime)
i=0
while [ ! -S /run/systemd/private ] && [ $i -lt 120 ]; do
	sleep 1; i=$((i + 1))
done
# `--wait` ends at running or degraded; bounded in case it never settles.
state=$(timeout 300 systemctl is-system-running --wait 2>/dev/null)
echo "guest: systemd says '$state' after $(( $(cut -d. -f1 /proc/uptime) - start )) s" >&2
systemctl --failed --no-legend --plain >&2 || true
echo "$state $(cut -d. -f1 /proc/uptime)" > $out/booted

i=0
while [ ! -e $out/stop ] && [ $i -lt "$HOLD" ]; do
	sleep 5; i=$((i + 5))
done
[ -e $out/stop ] && echo "guest: asked to stop" >&2 || echo "guest: held $HOLD s, ending" >&2
exit 0
