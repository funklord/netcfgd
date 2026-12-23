#!/bin/sh
# A cellular bearer that carries traffic (dirigent 10), on hull's MBIM modem
# (hull 0.90-061, `(modem mbim)`): a vm whose modem registers at home, takes
# a bearer on APN `internet` and gives 10.64.64.2/24 with its gateway and DNS
# at 10.64.64.1, and turns down APN `refused` by cause 33. netcfgd and its
# helper netcfgd-modem-mbim run in the machine, the helper writing the
# interface report and netcfgd configuring wwan0 from it. And hull 0.90-064's
# `(modem at)`, an AT tty and a USB ECM link, with netcfgd-modem-at: usb0
# leased by DHCP from the module once the helper has activated the context
# (project.md 10.1098), the card's ICCID reported, a refused APN left dark.
#
#     sh tests/hull/modem/run.sh HULL      from the repository's root,
#                                          after `make -C c`
#
# Needs mbimcli on the host, whose / the machine runs on beneath an overlay.
#
# HOW IT STOPS: each machine is under `timeout`, its script's every wait is
# counted; the core is this run's own, under MODEM_DIR, removed at the start
# of the next and at the end.
set -u
HULL=$1
here=tests/hull/modem
[ -d "$here" ] || { echo "modem: run this from the repository's root"; exit 1; }
[ -x c/netcfgd ] || { echo "modem: build the C first: make -C c"; exit 1; }
command -v mbimcli > /dev/null 2>&1 ||
	{ echo "modem: skipped: the host has no mbimcli (libmbim-utils), which the machine runs"; exit 0; }
dir=${MODEM_DIR:-build/modem}
case "$dir" in
	/*|*..*|'') echo "modem: MODEM_DIR must be relative and inside the tree" >&2; exit 1 ;;
esac
rm -rf "${dir:?}"
mkdir -p "$dir/run" "$dir/payload"
dir=$(cd "$dir" && pwd)
chmod 700 "$dir/run"
XDG_RUNTIME_DIR=$dir/run
export XDG_RUNTIME_DIR
cp c/netcfgd "$dir/payload/netcfgd"
cp helper/netcfgd-modem-mbim helper/netcfgd-modem-at "$here/guest.sh" "$here/guest-at.sh" "$dir/payload/"
failures=0
cases=0

# Each modem on each APN: hull's MBIM one with netcfgd-modem-mbim, and its AT
# tty + USB ECM one (hull 0.90-064) with netcfgd-modem-at.
# at:context is the AT modem with `resolvers = "context"` (10.1103): the lease names
# dead resolvers, the context the working one.
for run in mbim:internet mbim:refused at:internet at:refused at:context; do
	modem=${run%%:*}
	apn=${run#*:}
	guest=guest.sh
	[ "$modem" = at ] && guest=guest-at.sh
	printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "cell") (modem %s) (volumes (volume (host "%s") (guest "/payload") (mode ro))) (command "/bin/sh" "/payload/%s" "%s"))\n' \
		"$modem" "$dir/payload" "$guest" "$apn" > "$dir/$modem-$apn.conf"
	(cd / && timeout -k 3 170 "$HULL" run -f "$dir/$modem-$apn.conf") > "$dir/$modem-$apn.out" 2>&1
	grep -q '^GUEST DONE' "$dir/$modem-$apn.out" || {
		failures=$((failures + 1))
		echo "modem: FAIL: the $modem machine on APN $apn did not finish"
		sed 's/^/    /' "$dir/$modem-$apn.out" | tail -40
		continue
	}
	while read -r _ name verdict; do
		cases=$((cases + 1))
		if [ "$verdict" = ok ]; then
			printf 'modem: %-40s ok\n' "$name"
		else
			failures=$((failures + 1))
			printf 'modem: %-40s FAILED\n' "$name"
		fi
	done <<EOT
$(grep '^CHECK ' "$dir/$modem-$apn.out")
EOT
	[ "$failures" -eq 0 ] || grep -vE '^CHECK ' "$dir/$modem-$apn.out" | sed 's/^/    /' | tail -40
done
[ "$cases" -ge 14 ] || { echo "modem: only $cases checks were read"; failures=$((failures + 1)); }
rm -rf "${dir:?}"
printf 'modem: %u checks, %u failed\n' "$cases" "$failures"
[ "$failures" -eq 0 ]
