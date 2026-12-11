#!/bin/sh
# ipk.sh -- an OpenWrt package of a program already built for the machine.
#
#     sh tool/ipk.sh PROGRAM ARCHITECTURE OUT.ipk
#
# PROGRAM is a static netcfgd for that machine, as `make -C c netcfgd-static` with
# OpenWrt's toolchain makes it, and ARCHITECTURE opkg's word for the machine, as
# `opkg print-architecture` gives it. An `.ipk` is a gzipped tar of three members,
# and nothing here needs OpenWrt's build system to make one.
#
# **Installing configures nothing and starts nothing**, as with the Debian and
# Alpine packages (doc/journal.md 10.750): the init script is left disabled, because
# netifd is holding the network and a daemon that took over on `opkg install`
# could take a router off it.
#
# HOW IT STOPS: straight through. It writes into a directory of mktemp's, and takes
# that away by the path it was given.
set -eu
# A system's own modes for what it lays down (10.813): a builder's umask of
# 002 made what the package creates group-writable -- the keep list 0664, a
# new directory 0775. (apk leaves a directory the router already has alone:
# measured, /etc stayed 0755 under a package that carried it as 0775.)
umask 022
program=$1
architecture=$2
out=$3
here=$(cd "$(dirname "$0")/.." && pwd)
# A later build of a release, 0.10-001, has no hyphen here.
version=$(sed 's/-/_p/' "$here/VERSION")
size=$(wc -c < "$program")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/data/usr/sbin" "$work/data/usr/bin" "$work/data/etc/init.d" \
	"$work/data/etc/netcfgd" "$work/data/lib/upgrade/keep.d" "$work/control"
cp "$program" "$work/data/usr/sbin/netcfgd"
chmod 755 "$work/data/usr/sbin/netcfgd"
ln -s ../sbin/netcfgd "$work/data/usr/bin/ncfg"
# The switcher (project.md 10.874): on a router it hands the network from
# netifd to netcfgd and back, held until confirmed, since there is no console.
cp "$here/packaging/netcfgd_select.sh" "$work/data/usr/sbin/netcfgd_select.sh"
chmod 755 "$work/data/usr/sbin/netcfgd_select.sh"
cp "$here/packaging/procd/netcfgd" "$work/data/etc/init.d/netcfgd"
chmod 755 "$work/data/etc/init.d/netcfgd"
# strongSwan's updown command for an IPsec tunnel's XFRM interface (0324), at
# the path `make install` gives it and doc/first-run.md names: a router's
# swanctl connection says `updown = /usr/libexec/netcfgd/ipsec-updown ipsec0`.
mkdir -p "$work/data/usr/libexec/netcfgd"
cp "$here/packaging/hooks/ipsec-updown" "$work/data/usr/libexec/netcfgd/ipsec-updown"
chmod 755 "$work/data/usr/libexec/netcfgd/ipsec-updown"
# Every feature, commented, in the directory being configured (constraint 1's
# note): a router set up from its console has no network to look anything up
# with. About 31 kB on the overlay, beside a 3.7 MB program. netcfgd never
# reads it -- the loader takes `netcfgd.conf` and `conf.d/*.conf` by name.
cp "$here/doc/netcfgd.conf.example" "$work/data/etc/netcfgd/netcfgd.conf.example"
chmod 644 "$work/data/etc/netcfgd/netcfgd.conf.example"
# **What `sysupgrade` carries over, and the program is in it on purpose** (project.md
# 10.753). A firmware image holds no netcfgd and "keep settings" keeps only what is
# named, so a router whose port was handed to netcfgd came back with netifd no longer
# holding it and nothing else there to. The program is static, so it runs on whatever
# the new image brings; the store is this node's identity, which every paired device
# knows it by.
cat > "$work/data/lib/upgrade/keep.d/netcfgd" <<'KEEP'
/etc/netcfgd/
/root/.local/share/fuzznet/
/usr/sbin/netcfgd
/usr/sbin/netcfgd_select.sh
/usr/bin/ncfg
/usr/libexec/netcfgd/
/etc/init.d/netcfgd
/etc/rc.d/S21netcfgd
/etc/rc.d/K89netcfgd
KEEP

cat > "$work/control/control" <<CONTROL
Package: netcfgd
Version: $version
Architecture: $architecture
Installed-Size: $size
Section: net
Maintainer: Nabeel Sowan <nabeel@vibes.se>
Description: A network configuration daemon whose text file is the source of truth
CONTROL

cat > "$work/control/postinst" <<'SCRIPT'
#!/bin/sh
# The netcfgd that runs is the one before this until it is started again, and
# what it runs is kept across that (0134). One that does not run is not started.
[ -n "$IPKG_INSTROOT" ] || ! pidof netcfgd > /dev/null 2>&1 || /etc/init.d/netcfgd restart
exit 0
SCRIPT
chmod 755 "$work/control/postinst"

echo 2.0 > "$work/debian-binary"
(cd "$work/data" && tar --owner=0 --group=0 -czf ../data.tar.gz .)
(cd "$work/control" && tar --owner=0 --group=0 -czf ../control.tar.gz .)
(cd "$work" && tar --owner=0 --group=0 -czf pack.ipk ./debian-binary ./data.tar.gz ./control.tar.gz)
cp "$work/pack.ipk" "$out"
