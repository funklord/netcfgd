#!/bin/sh
# The package as `make deb` left it in dist/, with this tree's scripts and
# daemon in it, written to $1: a rig installs what somebody would install
# today, and a full package build is minutes. $2, where given, is the version it
# says it is, for an upgrade. From the repository's root.
#
# NCFG_DEB_AS_BUILT=1 takes the package exactly as built, nothing of the tree's
# in it: for the build about to be installed on a real machine, whose daemon is
# the package build's and not this tree's plain one (project.md 10.993).
set -eu
deb="dist/netcfgd_$(cat VERSION)_amd64.deb"
[ -f "$deb" ] || { echo "no package to install; run \`make deb\` first"; exit 1; }
if [ -n "${NCFG_DEB_AS_BUILT:-}" ] && [ -z "${2:-}" ]; then
	cp "$deb" "$1"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-package.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT INT TERM
dpkg-deb -R "$deb" "$work/pkg"
if [ -n "${NCFG_DEB_AS_BUILT:-}" ]; then
	# Only the version it says, for the upgrade.
	sed -i "s/^Version: .*/Version: $2/" "$work/pkg/DEBIAN/control"
	dpkg-deb --root-owner-group -b "$work/pkg" "$1" > /dev/null
	exit 0
fi
install -m 0755 packaging/netcfgd_select.sh "$work/pkg/usr/sbin/netcfgd_select.sh"
install -m 0755 packaging/hooks/dhcpcd-hook "$work/pkg/usr/libexec/netcfgd/dhcpcd-hook"
install -m 0755 packaging/sysvinit/netcfgd "$work/pkg/etc/init.d/netcfgd"
install -m 0755 packaging/sysvinit/netcfgd-wait-online "$work/pkg/etc/init.d/netcfgd-wait-online"
install -m 0644 packaging/systemd/netcfgd.service packaging/systemd/netcfgd-wait-online.service \
	"$work/pkg/usr/lib/systemd/system/"
install -D -m 0644 packaging/systemd/netcfgd.tmpfiles "$work/pkg/usr/lib/tmpfiles.d/netcfgd.conf"
install -m 0755 c/netcfgd "$work/pkg/usr/sbin/netcfgd"
for script in postinst prerm postrm; do
	grep -v '^#DEBHELPER#$' "debian/$script" > "$work/pkg/DEBIAN/$script"
	chmod 755 "$work/pkg/DEBIAN/$script"
done
cp debian/netcfgd.triggers "$work/pkg/DEBIAN/triggers"
[ -z "${2:-}" ] || sed -i "s/^Version: .*/Version: $2/" "$work/pkg/DEBIAN/control"
dpkg-deb --root-owner-group -b "$work/pkg" "$1" > /dev/null
