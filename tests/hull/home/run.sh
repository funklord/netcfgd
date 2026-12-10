#!/bin/sh
# The home rig: hull.conf, then the boxes it leaves started cold (project.md
# 10.966). Run as `make hull-home`, from the repository's root.
#
#     run.sh HULL           the whole of it, with a verdict
#     run.sh HULL hands-on  today's machines, left up for an hour to try
#
# HOW IT STOPS: each wait is bounded below, the machines leave on
# verdict/stop, and `hull run` is under a timeout of its own.
set -u
HULL=$1
here=tests/hull/home
v=$here/verdict
[ -d "$v" ] || { echo "home: run this from the repository's root"; exit 1; }
deb=$(ls dist/netcfgd_*_amd64.deb 2>/dev/null | head -1)
[ -n "$deb" ] || { echo "home: no package to install; run \`make deb\` first"; exit 1; }

# One at a time: two runs share the machines' names and the verdicts.
if "$HULL" ps 2>/dev/null | grep -qE '^(nas|backup|ml350) .* running'; then
	echo "home: these machines run already; end them with: touch $v/stop"
	exit 1
fi

# The package as built, with this tree's scripts and daemon in it: what is
# under test is what somebody would install today, and a full package build
# is minutes.
work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-home.XXXXXX") || exit 1
trap 'touch "${v:?}/stop"; rm -rf "${work:?}"' EXIT INT TERM
dpkg-deb -R "$deb" "$work/pkg" || exit 1
install -m 0755 packaging/netcfgd_select.sh "$work/pkg/usr/sbin/netcfgd_select.sh"
install -m 0755 packaging/hooks/dhcpcd-hook "$work/pkg/usr/libexec/netcfgd/dhcpcd-hook"
install -m 0755 packaging/sysvinit/netcfgd "$work/pkg/etc/init.d/netcfgd"
install -m 0755 packaging/sysvinit/netcfgd-wait-online "$work/pkg/etc/init.d/netcfgd-wait-online"
install -m 0755 c/netcfgd "$work/pkg/usr/sbin/netcfgd"
for script in postinst prerm postrm; do
	grep -v '^#DEBHELPER#$' "debian/$script" > "$work/pkg/DEBIAN/$script"
	chmod 755 "$work/pkg/DEBIAN/$script"
done
cp debian/netcfgd.triggers "$work/pkg/DEBIAN/triggers"
dpkg-deb --root-owner-group -b "$work/pkg" "$v/netcfgd.deb" > /dev/null || exit 1

images=$($HULL images 2>/dev/null)
for box in nas backup ml350; do
	if ! echo "$images" | grep -q "netcfgd/home-$box "; then
		timeout -k 30 1200 "$HULL" build -f "$here/$box.conf" "netcfgd/home-$box" || exit 1
	fi
done

start() { # $1 the spec, $2 the log's name
	rm -f "${v:?}/stop" "${v:?}/watch" "${v:?}/nas" "${v:?}/backup" "${v:?}/ml350"
	for mark in mac ready today installed round; do
		rm -f "${v:?}/${mark:?}-nas" "${v:?}/${mark:?}-backup" "${v:?}/${mark:?}-ml350"
	done
	timeout -k 30 3600 "$HULL" run -f "$1" > "$v/$2.log" 2>&1 &
	machines=$!
}
finish() {
	touch "$v/stop"
	wait "$machines"
}
verdicts() { # $1 seconds
	n=0
	while [ "$n" -lt "$1" ]; do
		[ "$(grep -l '^VERDICT' "$v/nas" "$v/backup" "$v/ml350" 2>/dev/null | wc -l)" = 3 ] && return 0
		[ -d "/proc/$machines" ] || return 1
		sleep 1
		n=$((n + 1))
	done
	return 1
}
bad=0
report() { # $1 which half
	for box in nas backup ml350; do
		sed "s/^/home: $1: $box: /" "$v/$box" 2>/dev/null
		grep -q '^VERDICT ok' "$v/$box" 2>/dev/null || { echo "home: $1: $box: not ok"; bad=1; }
	done
	# When each stopped and started answering, as the router saw it.
	sed "s/^/home: $1: router: /" "$v/watch" 2>/dev/null
}

if [ "${2:-}" = hands-on ]; then
	sed 's#"/payload/box.sh"#"/payload/hands-on.sh"#' "$here/hull.conf" > "$here/hands-on.conf"
	start "$here/hands-on.conf" hands-on
	echo "home: up for an hour; $HULL exec ml350 -- sh, and nas, backup, router."
	echo "home: the package is /verdict/netcfgd.deb there. End it: touch $v/stop"
	wait "$machines"
	exit 0
fi

start "$here/hull.conf" first
verdicts 1500
report first
if [ "$bad" = 0 ]; then
	for box in nas backup ml350; do
		timeout 180 "$HULL" commit "$box" "netcfgd/home-$box-after" > "$v/commit.log" 2>&1 ||
			{ cat "$v/commit.log"; bad=1; }
	done
fi
finish
if [ "$bad" = 0 ]; then
	start "$here/cold.conf" cold
	verdicts 600
	report cold
	finish
fi
exit "$bad"
