#!/bin/sh
# A cellular bearer that carries traffic (dirigent 10), on hull's MBIM modem
# (hull 0.90-061, `(modem mbim)`): a vm whose modem registers at home, takes
# a bearer on APN `internet` and gives 10.64.64.2/24 with its gateway and DNS
# at 10.64.64.1, and turns down APN `refused` by cause 33. netcfgd and its
# helper netcfgd-modem-mbim run in the machine, the helper writing the
# interface report and netcfgd configuring wwan0 from it.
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
cp helper/netcfgd-modem-mbim "$here/guest.sh" "$dir/payload/"
failures=0
cases=0

for apn in internet refused; do
	printf '(machine (source "dir:/") (backend vm) (mutable overlay) (network none) (hostname "cell") (modem mbim) (volumes (volume (host "%s") (guest "/payload") (mode ro))) (command "/bin/sh" "/payload/guest.sh" "%s"))\n' \
		"$dir/payload" "$apn" > "$dir/$apn.conf"
	(cd / && timeout -k 3 150 "$HULL" run -f "$dir/$apn.conf") > "$dir/$apn.out" 2>&1
	grep -q '^GUEST DONE' "$dir/$apn.out" || {
		failures=$((failures + 1))
		echo "modem: FAIL: the machine on APN $apn did not finish"
		sed 's/^/    /' "$dir/$apn.out" | tail -40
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
$(grep '^CHECK ' "$dir/$apn.out")
EOT
	[ "$failures" -eq 0 ] || grep -vE '^CHECK ' "$dir/$apn.out" | sed 's/^/    /' | tail -40
done
[ "$cases" -ge 5 ] || { echo "modem: only $cases checks were read"; failures=$((failures + 1)); }
rm -rf "${dir:?}"
printf 'modem: %u checks, %u failed\n' "$cases" "$failures"
[ "$failures" -eq 0 ]
