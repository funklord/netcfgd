#!/bin/sh
# malta's router test on a router's own board: OpenWrt's image for the LinkIt
# Smart 7688, a MediaTek MT7628, on hull's model of the board (its frame engine,
# its switch, its MIPS16 programs), one emulator deep where malta is two. The
# program is built here with OpenWrt's toolchain for the board, little-endian
# 32-bit MIPS, in a copy of the tracked tree, so c/ is left alone.
#
#     sh tests/hull/linkit/run.sh HULL        from the repository's root
#
# The board has no disk and takes no initrd, so the test's files go over its
# switch's port 0, hull's NAT, from a web server this script starts on the
# host's loopback (10.0.2.2 from inside), and `guest.sh` is started from the
# console. Its verdict is read off the console, between GUEST-BEGIN and
# GUEST-END, as malta's is.
#
# LINKIT_RELEASE=24.10.8 boots OpenWrt 24.10.8's image instead, the release
# before, with the same program, for router.sh alone: 24.10 has opkg, not apk,
# so the program and its procd script go in by hand, and switch.sh and malta's
# guest, which install the package, are not run.
#
# LINKIT_BREAK=nat, dhcp, dns or vlan leaves that out of router.sh's file, the
# control for its checks: such a run must end VERDICT bad, and ends before
# malta's guest.
#
# HOW IT STOPS: each download and the build under `timeout`, the run under
# drive.py, which bounds every wait, stops the board and ends the web server
# whatever happened.
set -u
HULL=$1
here=tests/hull/linkit
malta=tests/hull/malta
[ -d "$here" ] || { echo "linkit: run this from the repository's root"; exit 1; }
LINKIT_DIR=${LINKIT_DIR:-build/linkit}
case "$LINKIT_DIR" in
	/*|*..*|'') echo "linkit: LINKIT_DIR must be relative and inside the tree" >&2; exit 1 ;;
esac
dir=$LINKIT_DIR
mkdir -p "$dir"

# OpenWrt 25.12.7's, pinned by what was measured on 2026-12-22. The kmods
# directory publishes no sums of its own (its index is signed), so theirs are
# ours from that day.
release=25.12.7
base=https://downloads.openwrt.org/releases/$release/targets/ramips/mt76x8
kmods=$base/kmods/6.12.122-1-78608a14c7bef7b00a847b58e6ce0f2a
toolchain=openwrt-toolchain-$release-ramips-mt76x8_gcc-14.3.0_musl.Linux-x86_64.tar.zst
kernel=openwrt-$release-ramips-mt76x8-mediatek_linkit-smart-7688-initramfs-kernel.bin
kernel_sum=3df782197e2b6c98778157750799fac75cd528fdacc0aa5d64a3d4a72b5b2190
boots=${LINKIT_RELEASE:-$release}
case "$boots" in
"$release") ;;
24.10.8) # its sha256sums of 2026-12-28
	kernel=openwrt-$boots-ramips-mt76x8-mediatek_linkit-smart-7688-initramfs-kernel.bin
	kernel_sum=656f6f2ffc0ad72c002a2aa66ec5906b9ba431badad227913c15f22b1f74cbd8 ;;
*) echo "linkit: LINKIT_RELEASE is $release or 24.10.8, not '$boots'" >&2; exit 1 ;;
esac
fetch() { # $1 the URL, $2 the file, $3 its sha256
	if [ ! -f "$dir/$2" ]; then
		echo "linkit: fetching $2"
		timeout 600 curl -fsS -o "$dir/$2.part" "$1/$2" && mv "$dir/$2.part" "$dir/$2" ||
			{ rm -f "$dir/$2.part"; echo "linkit: could not fetch $2; no network?" >&2; exit 1; }
	fi
	[ "$(sha256sum < "$dir/$2" | cut -d' ' -f1)" = "$3" ] ||
		{ echo "linkit: $dir/$2 is not the pinned file; remove it to fetch again" >&2; exit 1; }
}
fetch "$base" "$toolchain" 1242ff819925de15163d90f6c41136ab549e389ceeb2dfa854c160c711b2bd8b
fetch "https://downloads.openwrt.org/releases/$boots/targets/ramips/mt76x8" "$kernel" "$kernel_sum"
fetch "$kmods" kmod-dummy-6.12.122-r1.apk eb17c60ec81440b522443d25318bbe93789649b036cb526cf408af401eff315c
fetch "$kmods" kmod-veth-6.12.122-r1.apk 3e1a77540813a1756e46c6c93bad65a3de62bca09d606c831534b146663f006d
fetch "$kmods" kmod-mac80211-hwsim-6.12.122.6.18.67-r1.apk eca23c7a14ccea35bcda6073d0456957cf6a71daf936df15b0115ddb47048912

tools=$dir/toolchain
if [ ! -d "$tools" ]; then
	mkdir -p "$tools.part" && tar --zstd -xf "$dir/$toolchain" -C "$tools.part" --strip-components=1 &&
		mv "$tools.part" "$tools" || { echo "linkit: could not unpack the toolchain" >&2; exit 1; }
fi
gcc=$(echo "$tools"/toolchain-*/bin/mipsel-openwrt-linux-musl-gcc)
[ -x "$gcc" ] || { echo "linkit: no mipsel-openwrt-linux-musl-gcc in $tools" >&2; exit 1; }
bin=$(dirname "$gcc")
# The kernel in U-Boot's LZMA image, as OpenWrt publishes it, unpacked for qemu.
python3 -I "$here/uimage.py" "$dir/$kernel" "$dir/wrt.fw" || exit 1

# The tracked tree and its submodules' tracked files, nothing built: a fresh
# copy each run, so an object of the host's never reaches the cross build.
rm -rf "${dir:?}/tree"
mkdir -p "$dir/tree"
git ls-files -z --recurse-submodules | tar --null -T - -cf - | tar -xf - -C "$dir/tree" ||
	{ echo "linkit: could not copy the tree" >&2; exit 1; }
echo "linkit: building netcfgd for mipsel_24kc"
staging=$(cd "$tools" && pwd)
path=$(cd "$bin" && pwd):$PATH
( cd "$dir/tree/c" && STAGING_DIR=$staging PATH=$path \
	timeout 1500 make -j8 CC=mipsel-openwrt-linux-musl-gcc AR=mipsel-openwrt-linux-musl-ar \
	netcfgd-static ) > "$dir/build.log" 2>&1 ||
	{ tail -20 "$dir/build.log"; echo "linkit: the build failed" >&2; exit 1; }
file "$dir/tree/c/netcfgd-static" | grep -q 'LSB.*MIPS' ||
	{ echo "linkit: that is not a little-endian MIPS program" >&2; exit 1; }

# /payload as malta's guest gets it, served as one tar; the program goes in as
# the package only, stripped, as malta's does (10.920).
top=$dir/top
rm -rf "${dir:?}/top"
mkdir -p "$top/payload" "$top/repo/packaging/procd" "$top/verdict" "$dir/srv"
cp "$dir/tree/c/netcfgd-static" "$dir/netcfgd.stripped"
# The copy has done its work: 167 MB that the next run makes afresh.
rm -rf "${dir:?}/tree"
STAGING_DIR=$tools "$bin/mipsel-openwrt-linux-musl-strip" "$dir/netcfgd.stripped"
APK=${APK:?} sh tool/openwrt_apk.sh "$dir/netcfgd.stripped" mipsel_24kc "$top/payload/netcfgd.apk" || exit 1
for module in $([ "$boots" = "$release" ] && echo dummy veth); do
	rm -rf "${dir:?}/kmod"
	mkdir -p "$dir/kmod"
	"$APK" extract --allow-untrusted --destination "$dir/kmod" "$dir/kmod-$module-6.12.122-r1.apk" &&
		cp "$dir"/kmod/lib/modules/*/$module.ko "$top/payload/$module.ko" ||
		{ echo "linkit: no $module.ko in its package" >&2; exit 1; }
done
# The radio test's hwsim, where the board's own modules are, so that its
# `insmod mac80211_hwsim` finds it by name as malta's kernel's own (10.1092).
rm -rf "${dir:?}/kmod"
mkdir -p "$dir/kmod" "$top/lib"
if [ "$boots" = "$release" ]; then
	"$APK" extract --allow-untrusted --destination "$dir/kmod" "$dir/kmod-mac80211-hwsim-6.12.122.6.18.67-r1.apk" &&
		mkdir -p "$top/lib/modules/6.12.122" &&
		cp "$dir"/kmod/lib/modules/6.12.122/mac80211_hwsim.ko "$top/lib/modules/6.12.122/" ||
		{ echo "linkit: no mac80211_hwsim.ko in its package" >&2; exit 1; }
fi
rm -rf "${dir:?}/kmod"
cp "$malta/guest.sh" "$malta/radio.sh" "$malta/lan.sh" "$malta/bridge.sh" "$malta/restart.sh" \
	"$malta/slot.sh" "$malta/wider.conf" "$top/payload/"
cp tests/hull/openwrt/payload.sh "$top/payload/payload.sh"
cp "$here/switch.sh" "$top/payload/switch.sh"
cp "$here/router.sh" "$top/payload/router.sh"
rm -f "$dir/break" "$dir/only-router"
if [ "$boots" != "$release" ]; then
	cp "$dir/netcfgd.stripped" "$top/payload/netcfgd"
	: > "$dir/only-router"
	echo "linkit: OpenWrt $boots, router.sh alone, the program installed by hand"
fi
case "${LINKIT_BREAK:-}" in
'') ;;
nat|dhcp|dns|vlan) echo "$LINKIT_BREAK" > "$top/payload/break"; echo "$LINKIT_BREAK" > "$dir/break"
	echo "linkit: router.sh's $LINKIT_BREAK left out on purpose; this run must end VERDICT bad" ;;
*) echo "linkit: LINKIT_BREAK is nat, dhcp, dns or vlan, not '$LINKIT_BREAK'" >&2; exit 1 ;;
esac
cp packaging/procd/netcfgd "$top/repo/packaging/procd/netcfgd"
: > "$top/payload/kernel-has-netfilter"
: > "$top/payload/ramdisk-root"
: > "$top/payload/keep-installed"
(cd "$top" && tar -cf - payload repo verdict lib) > "$dir/srv/payload.tar"
echo "linkit: payload $(wc -c < "$dir/srv/payload.tar") bytes, program $(wc -c < "$dir/netcfgd.stripped")"

# And a machine on the switch's port 1, the board's first segment, for
# switch.sh to reach or not by the switch's VLANs (10.1094) and to be
# router.sh's LAN host; and one on port 2, the second, its ISP (10.1092).
rm -rf "${dir:?}/lanbox" "${dir:?}/wanbox"
mkdir -p "$dir/lanbox/payload" "$dir/lanbox/verdict" "$dir/wanbox/payload" "$dir/wanbox/verdict"
cp "$here/lanbox.sh" "$here/lanhost.sh" "$here/lease.sh" "$dir/lanbox/payload/"
# udhcpc runs its script only where it may execute it.
chmod 755 "$dir/lanbox/payload/lease.sh"
cp "$here/wanbox.sh" "$dir/wanbox/payload/"
abs=$(cd "$dir" && pwd)
printf '(machines\n  (router (source "image:%s") (backend pc) (network nat) (segments "lan7688" "wan7688") (hostname "router") (tuning (pc (machine linkit-smart-7688))))\n  (lanbox (source "alpine:3.20") (backend vm) (memory "128M") (cpus 1) (network none) (segments "lan7688") (volumes (volume (host "%s") (guest "/payload") (mode ro)) (volume (host "%s") (guest "/verdict") (mode rw))) (command "sh" "/payload/lanbox.sh"))\n  (wanbox (source "netcfgd/devuan-server") (backend vm) (memory "256M") (cpus 1) (network none) (segments "wan7688") (volumes (volume (host "%s") (guest "/payload") (mode ro)) (volume (host "%s") (guest "/verdict") (mode rw))) (command "sh" "/payload/wanbox.sh")))\n' \
	"$abs/wrt.fw" "$abs/lanbox/payload" "$abs/lanbox/verdict" "$abs/wanbox/payload" "$abs/wanbox/verdict" > "$dir/router.conf"
python3 -I "$here/drive.py" "$HULL" "$dir"
