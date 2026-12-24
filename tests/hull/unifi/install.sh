#!/bin/sh
# Run in the guest by run.sh (`hull exec`): install UniFi OS Server from the
# shared installer without prompts, then wait, bounded, for its web port to
# answer. Writes /out/install.log, and /out/installed holding the port and
# the seconds from the installer's start to the first answer.
set -eu
installer=$(ls /installer/uosserver-*-linux-x64 | tail -1)
log=/out/install.log
t0=$(cut -d. -f1 /proc/uptime)

# The mark is written only once an install has answered: a failed one leaves
# the binaries and server.conf behind, and is installed over. The root is
# the machine's own and goes with it, the disks stay, so a new boot of the
# same disks installs again (--force-install) over the kept state.
mark=/var/lib/uosserver/.netcfgd-installed
if [ -f $mark ] && [ -x /usr/local/bin/uosserver ]; then
	echo "install: already installed; starting the service" >&2
	systemctl start uosserver.service || true
else
	echo "install: $installer --non-interactive --force-install" >&2
	# By systemd-run, as a unit of the guest's systemd: what `hull exec`
	# starts has no_new_privs, so the setuid newuidmap rootless podman needs
	# gains nothing, and loading the image failed "write to uid_map failed:
	# Operation not permitted". --force-install so a run a failure left
	# half-installed is installed over. stdin closed, so a prompt it did not
	# skip ends it rather than waiting; RuntimeMaxSec bounds it.
	systemd-run --wait --pipe --collect --quiet --unit=uosserver-install \
		-p RuntimeMaxSec=1500 \
		"$installer" --non-interactive --force-install < /dev/null > $log 2>&1 || {
		echo "install: the installer failed, exit $?; the end of $log:" >&2
		tail -30 $log >&2
		exit 1
	}
fi

# The port the installer chose, as it persisted it; 11443 where it says none.
port=$(sed -n 's/^web[_-]port *= *"*\([0-9]*\)"*/\1/p' /var/lib/uosserver/server.conf 2>/dev/null | head -1)
port=${port:-11443}
echo "install: waiting for https://127.0.0.1:$port/" >&2
i=0
until curl -ksf -o /dev/null --max-time 5 https://127.0.0.1:$port/api/ping \
	|| curl -ksf -o /dev/null --max-time 5 https://127.0.0.1:$port/; do
	i=$((i + 5))
	[ $i -lt 900 ] || { echo "install: nothing answered on $port in 900 s" >&2; exit 1; }
	sleep 5
done
t1=$(cut -d. -f1 /proc/uptime)
echo "port=$port seconds=$((t1 - t0))" > /out/installed
touch $mark
echo "install: answering on $port, $((t1 - t0)) s after the installer started" >&2
