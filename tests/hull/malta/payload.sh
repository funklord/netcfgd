#!/bin/sh
# Builds netcfgd with OpenWrt's toolchain and boots OpenWrt's malta-be kernel with
# it, running the router test there (doc/journal.md 10.742).
#
# `vmlinux.elf` carries the stock rootfs as its initramfs, and an `-initrd` is
# unpacked on top of it, so the test's files arrive with nothing of OpenWrt's
# changed but `/etc/rc.local`, which runs when the boot is done.
#
# Always exits 0 and reports through /verdict/malta.
#
# HOW IT STOPS: the build runs under `timeout` and qemu under another, the guest
# reboots itself when its payload ends and `-no-reboot` turns that into an exit,
# and a run that never prints the end marker reads as bad.
out=/verdict/malta
: > "$out"
say() { echo "$*" >> "$out"; echo "malta: $*"; }

toolchain=$(echo /malta/toolchain/toolchain-*)
export STAGING_DIR=/malta/toolchain
mkdir -p /tools
for tool in ar nm ranlib size strip objdump; do
	ln -sf "$toolchain/bin/mips-openwrt-linux-musl-$tool" "/tools/$tool"
done
export PATH=/tools:$toolchain/bin:$PATH

mkdir -p /work
(cd /repo && tar -cf - --exclude='*.o' --exclude='*.a' --exclude='*.d' \
	--exclude=fuzznet-build --exclude='fuzznet/build*' --exclude=.git \
	--exclude=fuzznet/qtty --exclude=fuzznet/monocypher --exclude=fuzznet/flog --exclude=.build-flags --exclude=c/netcfgd \
	--exclude=c/netcfgd-static c client fuzznet monocypher mbedtls/library mbedtls/include flog VERSION) | tar -xf - -C /work
cd /work/c || { say "VERDICT bad: the tree did not copy"; exit 0; }
timeout 1500 make -j4 CC=mips-openwrt-linux-musl-gcc netcfgd-static > /verdict/build.log 2>&1
built=$?
say "built: exit $built, $(file netcfgd-static 2>/dev/null | cut -d: -f2 | cut -d, -f1-3)"
file netcfgd-static 2>/dev/null | grep -q 'MSB.*MIPS' ||
	{ tail -20 /verdict/build.log >> "$out"; say "VERDICT bad: that is not a MIPS program"; exit 0; }
say "segments: $(size netcfgd-static | awk 'NR==2 { print "text", $1, "bss", $3 }')"

# What the guest gets, laid over the stock rootfs.
top=/overlay
mkdir -p $top/payload $top/repo/packaging/procd $top/verdict $top/etc
# The stripped program is packed from outside the overlay: the guest runs the
# package's copy, and one left in /payload sat in the guest's RAM unread, about
# 2.7 MB of a 128 MB machine whose root is already in that RAM (project.md 10.920).
cp netcfgd-static /work/netcfgd.stripped
"$toolchain/bin/mips-openwrt-linux-musl-strip" /work/netcfgd.stripped
# The apk-v3 package of 25.12 (10.813), made by the apk-tools the image built,
# from every file the tool packs: the whole of packaging/ and the example, not a
# list here that the tool outgrows (it gained three on 2026-11-18, b2a594ab, and
# this rig made no package from then until it was found, project.md 10.897).
(cd /work && mkdir -p tool doc && cp /repo/tool/openwrt_apk.sh tool/openwrt_apk.sh &&
	cp -R /repo/packaging . && cp /repo/doc/netcfgd.conf.example doc/ &&
	APK=/malta/apk-tools/build/src/apk sh tool/openwrt_apk.sh /work/netcfgd.stripped mips_24kc \
		$top/payload/netcfgd.apk)
say "package: $(wc -c < $top/payload/netcfgd.apk 2>/dev/null) bytes"
cp /malta/module/lib/modules/*/dummy.ko $top/payload/dummy.ko
cp /malta/veth/lib/modules/*/veth.ko $top/payload/veth.ko
cp /payload/guest.sh /payload/radio.sh /payload/lan.sh /payload/bridge.sh /payload/restart.sh /payload/slot.sh \
	/payload/wider.conf $top/payload/
cp /repo/tests/hull/openwrt/payload.sh $top/payload/payload.sh
cp /repo/packaging/procd/netcfgd $top/repo/packaging/procd/netcfgd
: > $top/payload/kernel-has-netfilter
# The root here is the initramfs, in RAM (see tests/hull/openwrt/payload.sh), and
# guest.sh goes on with the package after the shared payload (10.813).
: > $top/payload/ramdisk-root
: > $top/payload/keep-installed
printf '%s\n' '#!/bin/sh' 'sh /payload/guest.sh > /dev/console 2>&1 &' 'exit 0' > $top/etc/rc.local
(cd $top && find . | cpio -o -H newc --quiet > /malta/overlay.cpio)

# **The console from a run before this one is not this run's.** The verdict
# volume outlives a run, and a qemu that never started -- the tap it was given
# missing, as `hull-armsr` once was -- left the last run's GUEST-END in place
# and the old guest's two VERDICT ok read as this one's (10.815). So it is
# emptied first, and a qemu that did not leave cleanly is a bad run whatever
# the console holds.
: > /verdict/console
say "booting"
timeout -k 10 1200 qemu-system-mips -M malta -cpu 24Kc -m 128 -display none -monitor none \
	-no-reboot -nic none -vga none -serial file:/verdict/console -kernel /malta/vmlinux.elf \
	-initrd /malta/overlay.cpio -append 'console=ttyS0,115200'
ran=$?
say "qemu left with $ran"
[ "$ran" -eq 0 ] || say "VERDICT bad: qemu did not leave cleanly"
grep -q 'GUEST-END' /verdict/console 2>/dev/null ||
	{ tail -30 /verdict/console >> "$out"; say "VERDICT bad: the guest never finished"; exit 0; }
sed -n '/GUEST-BEGIN/,/GUEST-END/p' /verdict/console | tr -d '\r' | grep -v 'GUEST-' >> "$out"
if grep -q "^VERDICT bad" "$out" || [ "$(grep -c "^VERDICT ok" "$out")" -ne 2 ]; then
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
