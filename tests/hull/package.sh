#!/bin/sh
# The package as `make deb` left it in dist/, with this tree's scripts and
# daemon in it, written to $1: a rig installs what somebody would install
# today, and a full package build is minutes. From the repository's root.
set -eu
deb=$(ls dist/netcfgd_*_amd64.deb 2>/dev/null | head -1)
[ -n "$deb" ] || { echo "no package to install; run \`make deb\` first"; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-package.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT INT TERM
dpkg-deb -R "$deb" "$work/pkg"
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
dpkg-deb --root-owner-group -b "$work/pkg" "$1" > /dev/null
