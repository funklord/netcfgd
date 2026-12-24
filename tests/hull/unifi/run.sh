#!/bin/sh
# The UniFi OS Server test controller (hull.conf says what it is).
#
#     run.sh fetch   the installer, once, into ~/.cache/netcfgd-unifi/installer,
#                    checked against the sha256 Ubiquiti's fw-update API lists
#     run.sh up      fetch, the image if absent, the disks if absent, boot the
#                    vm in the background and install UniFi OS Server in it
#     run.sh down    ask the guest to end, then stop the vm
#     run.sh clean   remove the disks (the controller's whole state), by name
#
# Everything waits with a bound. The vm ends by itself after HOLD seconds
# (guest.sh, 6 h by default) if nobody runs `down`.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cache=${NETCFGD_UNIFI_CACHE:-$HOME/.cache/netcfgd-unifi}
version=6.0.24
installer=uosserver-$version-linux-x64
api='https://fw-update.ubnt.com/api/firmware-latest?filter=eq~~product~~unifi-os-server&filter=eq~~channel~~release'
PATH=$PATH:/usr/sbin:/sbin

say() { echo "unifi: $*" >&2; }

# The release Ubiquiti lists for linux-x64: version, sha256 and URL, one per
# line. The listing moves on when a release does; the pinned version is ours.
listing() {
	curl -fsS --max-time 30 "$api" | python3 -I -c '
import json, sys
for f in json.load(sys.stdin)["_embedded"]["firmware"]:
	if f["platform"] == "linux-x64":
		print(f["version"].lstrip("v")); print(f["sha256_checksum"]); print(f["_links"]["data"]["href"])
'
}

fetch() {
	mkdir -p "$cache/installer" "$cache/disk"
	file=$cache/installer/$installer
	listed=$(listing) || { listed=; say "Ubiquiti's listing did not answer; the file is not checked"; }
	set -- $listed - - -
	[ "$1" = "$version" ] || [ "$1" = - ] || say "Ubiquiti lists $1 now, this rig pins $version"
	sum= url=
	[ "$1" = "$version" ] && { sum=$2; url=$3; }
	if [ ! -f "$file" ]; then
		[ -n "$url" ] || { say "no URL for $version in the listing; fetch it by hand into $file"; exit 1; }
		say "fetching $installer from $url"
		timeout 1800 curl -fsSL --retry 3 -o "$file.part" "$url"
		mv "$file.part" "$file"
	fi
	if [ -n "$sum" ]; then
		echo "$sum  $file" | sha256sum -c --quiet || { say "$file does not match the listed sha256 $sum"; exit 1; }
		say "$installer matches the listed sha256 $sum"
	fi
	chmod 0755 "$file"
}

disks() {
	mkdir -p "$cache/disk"
	# Sparse: each takes only what the guest writes.
	# /var/tmp is the installer's scratch, 2.5 GB of it while it unpacks, and
	# a sparse image keeps every block once written: made afresh at each up
	# and removed at down, so it holds nothing between runs.
	rm -f "$cache/disk/vartmp.img"
	for d in home:48G uosserver:4G vartmp:8G; do
		img=$cache/disk/${d%%:*}.img
		[ -f "$img" ] && continue
		say "making $img, ${d#*:} sparse"
		truncate -s "${d#*:}" "$img"
		mkfs.ext4 -q -L "${d%%:*}" "$img"
	done
}

machine_id() {
	hull ps | awk '$1 == "unifi" && $5 == "running" { print $1; exit }'
}

up() {
	# Before the disks: disks remakes vartmp.img, which a running machine holds.
	[ -z "$(machine_id)" ] || { say "a unifi machine is already running: $(machine_id)"; exit 1; }
	fetch
	disks
	[ -e "$here/cache" ] || ln -s "$cache" "$here/cache"
	mkdir -p "$here/out"
	rm -f "$here/out/booted" "$here/out/stop" "$here/out/installed"
	t_boot=$(date +%s)
	if ! hull images | grep -q '^netcfgd/unifi[[:space:]]'; then
		say "building netcfgd/unifi"
		timeout -k 30 1800 hull build -f "$here/hull.conf" netcfgd/unifi
	fi
	say "booting; the vm's log is $here/out/hull.log"
	(cd "$here" && setsid nohup hull run -f hull.conf > out/hull.log 2>&1 < /dev/null &)
	i=0
	while [ ! -f "$here/out/booted" ] && [ $i -lt 600 ]; do sleep 2; i=$((i + 2)); done
	[ -f "$here/out/booted" ] || { say "the guest never said it had booted; see out/hull.log"; exit 1; }
	id=$(machine_id)
	say "machine $id booted in $(( $(date +%s) - t_boot )) s: systemd $(cat "$here/out/booted")"
	t0=$(date +%s)
	timeout 1800 hull exec "$id" -- sh /payload/install.sh
	say "installed and answering in $(( $(date +%s) - t0 )) s: https://$(hull ps | awk '$1 == "unifi" { print $2 }'):11443/ ($(cat "$here/out/installed"))"
}

down() {
	id=$(machine_id)
	[ -n "$id" ] || { say "no unifi machine is running"; return 0; }
	touch "$here/out/stop"
	i=0
	while [ -n "$(machine_id)" ] && [ $i -lt 180 ]; do sleep 3; i=$((i + 3)); done
	[ -z "$(machine_id)" ] || { say "still up after 180 s, stopping $id"; hull stop --timeout 60 "$id"; }
	rm -f "$cache/disk/vartmp.img"
	say "stopped"
}

clean() {
	[ -z "$(machine_id)" ] || { say "stop the machine first"; exit 1; }
	for d in home uosserver vartmp; do rm -f "$cache/disk/$d.img"; done
	# What setup.sh kept of the controller just removed.
	for f in credentials api-key cert.der fingerprint setup.log body headers cookies; do rm -f "$here/out/$f"; done
	rm -f "$here/cache"
}

case ${1:-} in
fetch) fetch ;;
up) up ;;
down) down ;;
clean) clean ;;
*) echo "usage: $0 fetch|up|down|clean" >&2; exit 2 ;;
esac
