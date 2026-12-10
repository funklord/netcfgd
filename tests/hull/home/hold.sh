#!/bin/sh
# Keeps a box up for somebody at its console (`hull exec`), and leaves.
#
# HOW IT STOPS: /verdict/stop, or an hour.
n=0
while [ ! -e /verdict/stop ] && [ "$n" -lt 3600 ]; do sleep 1; n=$((n + 1)); done
# The NAS may be gone already, and a hard mount then holds the machine up.
grep -q ' /mnt/nas nfs' /proc/mounts && umount -f -l /mnt/nas
exit 0
