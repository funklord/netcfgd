#!/bin/sh
# The home rig: hull.conf, then the boxes it leaves started cold (project.md
# 10.966), and those configured from one of them (10.968, from_one.sh). Run as `make hull-home`, from the repository's root.
#
#     run.sh HULL           the whole of it, with a verdict
#     run.sh HULL cold      its second half, on the images the first one kept
#     run.sh HULL hands-on  today's machines, left up for an hour to try
#
# HOW IT STOPS: each wait is bounded below, the machines leave on
# verdict/stop, and `hull run` is under a timeout of its own.
set -u
HULL=$1
here=tests/hull/home
v=$here/verdict
[ -d "$v" ] || { echo "home: run this from the repository's root"; exit 1; }
# One at a time: two runs share the machines' names and the verdicts.
if "$HULL" ps 2>/dev/null | grep -qE '^(nas|backup|ml350) .* running'; then
	echo "home: these machines run already; end them with: touch $v/stop"
	exit 1
fi

trap 'touch "${v:?}/stop"' EXIT INT TERM
# NCFG_HOME_FROM names a released package to take the machines over with, so
# that the upgrade is the one the real machines get: with it and
# NCFG_DEB_AS_BUILT=1, from what they run to what `make deb` left in dist/.
if [ -n "${NCFG_HOME_FROM:-}" ]; then
	cp "$NCFG_HOME_FROM" "$v/netcfgd.deb" || exit 1
else
	sh tests/hull/package.sh "$v/netcfgd.deb" || exit 1
fi
# And a later build of it, to upgrade to.
sh tests/hull/package.sh "$v/netcfgd-next.deb" "$(cut -d- -f1 VERSION)-999" || exit 1

images=$($HULL images 2>/dev/null)
for box in nas backup ml350; do
	if ! echo "$images" | grep -q "netcfgd/home-$box "; then
		timeout -k 30 1200 "$HULL" build -f "$here/$box.conf" "netcfgd/home-$box" || exit 1
	fi
done

start() { # $1 the spec, $2 the log's name
	rm -f "${v:?}/stop" "${v:?}/watch" "${v:?}/held" "${v:?}/continuity-end" "${v:?}/ml350-continuity.log" "${v:?}/nas" "${v:?}/backup" "${v:?}/ml350"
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

if [ "${2:-}" != cold ]; then
	start "$here/hull.conf" first
	verdicts 1900
	report first
fi
if [ "$bad" = 0 ] && [ "${2:-}" != cold ]; then
	for box in nas backup ml350; do
		# A few seconds, and over three minutes on a machine at load 80 (2026-12-31).
		timeout 600 "$HULL" commit "$box" "netcfgd/home-$box-after" > "$v/commit.log" 2>&1 ||
			{ cat "$v/commit.log"; echo "home: $box could not be kept for the cold start"; bad=1; }
	done
fi
[ "${2:-}" = cold ] || finish
if [ "$bad" = 0 ]; then
	start "$here/cold.conf" cold
	verdicts 600
	report cold
	if [ "$bad" = 0 ]; then
		timeout -k 30 1800 bash "$here/from_one.sh" "$HULL" || bad=1
	fi
	finish
fi
exit "$bad"
