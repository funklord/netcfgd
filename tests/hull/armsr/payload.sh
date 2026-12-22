#!/bin/sh
# Builds netcfgd with OpenWrt's arm64 toolchain and boots OpenWrt's armsr-armv8
# kernel with it, running the router test there (doc/journal.md 10.814): malta's
# payload.sh with arm64's names, and malta's guest.sh and wider.conf, so the two
# tiers run one test on two machines.
#
# The initramfs kernel carries the stock rootfs, and an `-initrd` is unpacked on
# top of it, so the test's files arrive with nothing of OpenWrt's changed but
# `/etc/rc.local`, which runs when the boot is done.
#
# Always exits 0 and reports through /verdict/armsr.
#
# HOW IT STOPS: the build runs under `timeout` and qemu under another, the guest
# reboots itself when its payload ends and `-no-reboot` turns that into an exit,
# and a run that never prints the end marker reads as bad.
out=/verdict/armsr
: > "$out"
say() { echo "$*" >> "$out"; echo "armsr: $*"; }

toolchain=$(echo /armsr/toolchain/toolchain-*)
export STAGING_DIR=/armsr/toolchain
mkdir -p /tools
for tool in ar nm ranlib size strip objdump; do
	ln -sf "$toolchain/bin/aarch64-openwrt-linux-musl-$tool" "/tools/$tool"
done
export PATH=/tools:$toolchain/bin:$PATH

mkdir -p /work
(cd /repo && tar -cf - --exclude='*.o' --exclude='*.a' --exclude='*.d' \
	--exclude=fuzznet-build --exclude='fuzznet/build*' --exclude=.git \
	--exclude=fuzznet/qtty --exclude=fuzznet/monocypher --exclude=fuzznet/flog --exclude=.build-flags --exclude=c/netcfgd \
	--exclude=c/netcfgd-static c client fuzznet monocypher mbedtls/library mbedtls/include flog VERSION) | tar -xf - -C /work
cd /work/c || { say "VERDICT bad: the tree did not copy"; exit 0; }
timeout 1500 make -j4 CC=aarch64-openwrt-linux-musl-gcc netcfgd-static > /verdict/build.log 2>&1
built=$?
say "built: exit $built, $(file netcfgd-static 2>/dev/null | cut -d: -f2 | cut -d, -f1-3)"
file netcfgd-static 2>/dev/null | grep -q 'LSB.*aarch64' ||
	{ tail -20 /verdict/build.log >> "$out"; say "VERDICT bad: that is not an arm64 program"; exit 0; }
say "segments: $(size netcfgd-static | awk 'NR==2 { print "text", $1, "bss", $3 }')"

# What the guest gets, laid over the stock rootfs.
top=/overlay
mkdir -p $top/payload $top/repo/packaging/procd $top/verdict $top/etc
# The stripped program is packed from outside the overlay: the guest runs the
# package's copy, and one left in /payload sat in the guest's RAM unread, about
# 2.7 MB of a 128 MB machine whose root is already in that RAM (project.md 10.920).
cp netcfgd-static /work/netcfgd.stripped
"$toolchain/bin/aarch64-openwrt-linux-musl-strip" /work/netcfgd.stripped
# The apk-v3 package of 25.12 (10.813), made by the apk-tools the image built,
# from every file the tool packs: the whole of packaging/ and the example, not a
# list here that the tool outgrows (it gained three on 2026-11-18, b2a594ab, and
# this rig made no package from then until it was found, project.md 10.897).
(cd /work && mkdir -p tool doc && cp /repo/tool/openwrt_apk.sh tool/openwrt_apk.sh &&
	cp -R /repo/packaging . && cp /repo/doc/netcfgd.conf.example doc/ &&
	APK=/armsr/apk-tools/build/src/apk sh tool/openwrt_apk.sh /work/netcfgd.stripped aarch64_generic \
		$top/payload/netcfgd.apk)
say "package: $(wc -c < $top/payload/netcfgd.apk 2>/dev/null) bytes"
cp /armsr/module/lib/modules/*/dummy.ko $top/payload/dummy.ko
cp /armsr/veth/lib/modules/*/veth.ko $top/payload/veth.ko
cp /repo/tests/hull/malta/guest.sh /repo/tests/hull/malta/prefix.sh /repo/tests/hull/malta/pppoe.sh \
	/repo/tests/hull/malta/lan.sh /repo/tests/hull/malta/bridge.sh /repo/tests/hull/malta/restart.sh \
	/repo/tests/hull/malta/slot.sh \
	/repo/tests/hull/malta/wg.sh /repo/tests/hull/malta/wider.conf $top/payload/
# armsr's image carries no wireless stack, so guest.sh says the radio half was not
# run and why, rather than failing it or passing over it.
echo "armsr's image has no cfg80211, wpad or iw (hull-malta runs it)" > $top/payload/no-radio
cp /repo/tests/hull/openwrt/payload.sh $top/payload/payload.sh
cp /repo/packaging/procd/netcfgd $top/repo/packaging/procd/netcfgd
: > $top/payload/kernel-has-netfilter
# And an ISP behind each of the guest's two NICs: DHCPv6 for prefix.sh (10.815),
# PPPoE for pppoe.sh (10.816); and uradvd, for prefix.sh to advertise with (10.817).
cp /armsr/uradvd.apk $top/payload/uradvd.apk
# And WireGuard, for wg.sh (10.824): the module packages, this end's key and the
# far peer's public one. The far peer is this machine, set up once qemu runs.
mkdir -p $top/payload/wg
cp /armsr/wg/kmod-*.apk $top/payload/wg/
wg genkey > /run/wg-guest.key
wg genkey > /run/wg-peer.key
cp /run/wg-guest.key $top/payload/wg/guest.key
wg pubkey < /run/wg-peer.key > $top/payload/wg/peer.pub
: > $top/payload/isp6
: > $top/payload/pppoe
# And a home behind the router, on a third NIC, whose host is here (10.820).
: > $top/payload/home
# The root here is the initramfs, in RAM (see tests/hull/openwrt/payload.sh), and
# guest.sh goes on with the package after the shared payload (10.813).
: > $top/payload/ramdisk-root
: > $top/payload/keep-installed
printf '%s\n' '#!/bin/sh' 'sh /payload/guest.sh > /dev/console 2>&1 &' 'exit 0' > $top/etc/rc.local
(cd $top && find . | cpio -o -H newc --quiet > /armsr/overlay.cpio)

# **The ISP: kea-dhcp6 on a tap the guest's virtio NIC is**, configured as
# `tests/hull/delegation/isp.sh` configures it, so the two tiers delegate the same.
# kea binds only an interface with a usable link-local, and a tap has carrier, and
# so a link-local, only once qemu holds it -- so qemu starts first, in the
# background, and kea once the address has settled. The guest asks for a prefix
# well after its boot, so kea is there first.
# The tap driver is a module of the host's kernel, which this machine runs
# (hull.conf), so it is loaded here, and the node made where the image has none.
modprobe tun 2>> "$out"
if [ ! -e /dev/net/tun ]; then
	mkdir -p /dev/net
	mknod /dev/net/tun c 10 200 2>> "$out"
fi
ip tuntap add dev tap0 mode tap 2>> "$out" || {
	say "note: no tap, so prefix.sh will find no ISP"
	say "  kernel $(uname -r); modules: $(ls /lib/modules 2>&1 | tr '\n' ' ')"
	say "  /dev/net/tun: $(ls -l /dev/net/tun 2>&1); tun loaded: $(grep -c '^tun ' /proc/modules)"
	say "  modprobe: $(modprobe -v tun 2>&1 | tr '\n' ' ' | cut -c1-160)"
}
ip tuntap add dev tap1 mode tap 2>> "$out" || say "note: no second tap, so pppoe.sh will find no server"
ip link set tap1 up 2>/dev/null
# **The home's host, in a namespace of its own on a third tap**, so what it sends
# to the ISP's addresses -- this machine's, on tap0 -- has to be forwarded by the
# router: IPv4 to 192.0.2.1 only returns through its masquerade, there being no
# route here to 192.168.9.0/24, and IPv6 to 2001:db8:aaaa:ffff::1 only from the
# delegated prefix, routed back through the router's link-local, which its MAC
# makes. Its IPv6 address and default route come from the router's uradvd.
#
# **Moved into the namespace after qemu has opened it**, not before: qemu opens
# `ifname=tap2` in its own namespace, so a tap moved away first is not found and
# qemu makes another, and the one in the namespace is never attached (10.820).
ip tuntap add dev tap2 mode tap 2>> "$out"
ip netns add home 2>> "$out"
ip addr add 192.0.2.1/24 dev tap0 2>> "$out"
ip -6 addr add 2001:db8:aaaa:ffff::1/64 dev tap0 nodad 2>> "$out"
# The two routes wait for qemu: a tap has no carrier until it holds it, and a
# route through a link without one is refused ("Nexthop device is not up").
# **And the access concentrator on the second**, as `tests/live/pppoe-session.sh`
# runs it, with the plugin path given for the reason that file gives: Debian's is
# not where pppoe-server looks by default.
cat > /run/ac.options <<'OPTIONS'
noauth
lcp-echo-interval 10
lcp-echo-failure 2
ms-dns 192.0.2.53
logfile /run/ac-pppd.log
+ipv6
OPTIONS
# The concentrator's own pppd needs ppp in this machine's kernel, the host's,
# where it is modules (hull.conf).
modprobe -a ppp_generic pppoe 2>> "$out"
plugin=$(ls /usr/lib/pppd/*/rp-pppoe.so 2>/dev/null | head -1)
sysctl -q -w net.ipv6.conf.tap0.accept_dad=0 2>/dev/null
ip link set tap0 up 2>/dev/null
ip -6 addr add 2001:db8:aaaa::1/64 dev tap0 nodad 2>/dev/null
# kea writes a DUID on its first start, and the slim image has no directory for
# it -- what `tests/hull/delegation/hull.conf` met first.
mkdir -p /run/kea /var/lib/kea
cat > /run/kea/kea.json <<'JSON'
{ "Dhcp6": {
  "interfaces-config": { "interfaces": [ "tap0" ] },
  "lease-database": { "type": "memfile", "persist": false },
  "valid-lifetime": 600,
  "preferred-lifetime": 300,
  "option-data": [ { "name": "dns-servers", "data": "2001:db8:aaaa::53" } ],
  "subnet6": [ {
      "id": 1,
      "subnet": "2001:db8:aaaa::/48",
      "pools": [ { "pool": "2001:db8:aaaa::100 - 2001:db8:aaaa::200" } ],
      "pd-pools": [ { "prefix": "2001:db8:1234::", "prefix-len": 48, "delegated-len": 56 } ],
      "interface": "tap0"
  } ]
} }
JSON

# **The console from a run before this one is not this run's.** The verdict
# volume outlives a run, and a qemu that never started -- the tap it was given
# missing, as `hull-armsr` once was -- left the last run's GUEST-END in place
# and the old guest's two VERDICT ok read as this one's (10.815). So it is
# emptied first, and a qemu that did not leave cleanly is a bad run whatever
# the console holds.
: > /verdict/console
say "booting"
# 128 MB, the floor of what OpenWrt 25.12 still builds for, and what a cheap
# router has; the root here is an initramfs in that RAM besides, which a router
# keeps in flash, so this is harder than the router it stands for. `virt`'s
# console is its PL011. `cma=0`: the generic arm64 kernel sets 32 MB aside for
# contiguous allocations, a quarter of this RAM that nothing here asks for and the
# kernel's own allocations cannot use; with it the guest ran out of memory at
# 240 s with 42 MB "free", 24 of them that (2026-12-22).
timeout -k 10 1800 qemu-system-aarch64 -M virt -cpu cortex-a53 -smp 2 -m 128 -display none \
	-monitor none -no-reboot -serial file:/verdict/console -kernel /armsr/Image \
	-netdev tap,id=wan,ifname=tap0,script=no,downscript=no \
	-device virtio-net-pci,netdev=wan,mac=52:54:00:12:34:56,romfile= \
	-netdev tap,id=dsl,ifname=tap1,script=no,downscript=no \
	-device virtio-net-pci,netdev=dsl,mac=52:54:00:12:34:57,romfile= \
	-netdev tap,id=home,ifname=tap2,script=no,downscript=no \
	-device virtio-net-pci,netdev=home,mac=52:54:00:12:34:58,romfile= \
	-initrd /armsr/overlay.cpio -append 'console=ttyAMA0,115200 cma=0' &
qemu=$!
n=0
until ip -o -6 addr show dev tap0 scope link 2>/dev/null | grep -v tentative | grep -q fe80 ||
	[ $n -gt 100 ]; do
	sleep 0.2
	n=$((n + 1))
done
kea-dhcp6 -c /run/kea/kea.json > /run/kea/kea.log 2>&1 &
kea=$!
# **And the ISP's router advertisement**, which is where an IPv6 default route
# comes from: DHCPv6 has no router option. Managed, as an ISP that delegates sends
# it, with no prefix to build an address from (10.822).
cat > /run/radvd.conf <<'RADVD'
interface tap0 {
	AdvSendAdvert on;
	AdvManagedFlag on;
	AdvOtherConfigFlag on;
	AdvDefaultLifetime 1800;
	MinRtrAdvInterval 3;
	MaxRtrAdvInterval 10;
};
RADVD
# radvd will not advertise from a machine that does not forward, and the ISP does.
sysctl -q -w net.ipv6.conf.all.forwarding=1
radvd -C /run/radvd.conf -p /run/radvd.pid -m stderr > /run/radvd.log 2>&1
ip -6 route add 2001:db8:1234::/56 via fe80::5054:ff:fe12:3456 dev tap0 2>> "$out"
# The router's WireGuard peer, across the ISP's link: 10.99.0.1, listening on
# 51820, expecting the router's key from 192.0.2.2:51821.
modprobe wireguard 2>> "$out"
ip link add wgo type wireguard 2>> "$out"
wg set wgo private-key /run/wg-peer.key listen-port 51820 \
	peer "$(wg pubkey < /run/wg-guest.key)" allowed-ips 10.99.0.2/32 endpoint 192.0.2.2:51821 2>> "$out"
ip addr add 10.99.0.1/24 dev wgo 2>> "$out"
ip link set wgo up 2>> "$out"
ip link set tap2 netns home 2>> "$out"
ip netns exec home sh -c 'ip link set lo up; sysctl -q -w net.ipv6.conf.tap2.accept_ra=2;
	ip link set tap2 up; ip addr add 192.168.9.50/24 dev tap2' 2>> "$out"
n=0
until ip netns exec home cat /sys/class/net/tap2/carrier 2>/dev/null | grep -q 1 || [ $n -gt 100 ]; do
	sleep 0.2
	n=$((n + 1))
done
ip netns exec home ip route add default via 192.168.9.1 2>> "$out"
# Every DHCPv6 packet on the ISP's wire, decoded, for while it fails: what kea sent
# is the question when a client keeps soliciting (10.815). Ends with qemu.
timeout 1300 tcpdump -i tap0 -n -l -vv -s0 udp port 546 or udp port 547 > /run/dhcp6.txt 2>/dev/null &
capture=$!
timeout 1300 tcpdump -i tap0 -n -l icmp or icmp6 > /run/icmp0.txt 2>/dev/null &
icmp0=$!
ip netns exec home timeout 1300 tcpdump -i tap2 -n -l icmp or icmp6 > /run/icmp2.txt 2>/dev/null &
icmp2=$!
say "kea $(dpkg-query -W -f='${Version}' kea-dhcp6-server 2>/dev/null) on tap0 after $((n / 5)) s"
pppoe-server -I tap1 -L 10.64.0.1 -R 10.64.0.100 -N 1 -O /run/ac.options -g "$plugin" -k \
	> /run/ac.log 2>&1 &
ac=$!
# **And DHCPv6 over the session**, as a DSL ISP delivers IPv6: a second kea on the
# concentrator's own end of it, started once IPv6CP has given that end a
# link-local, delegating from 2001:db8:5678::/48 (10.826). Watched for while qemu
# lives, started once.
cat > /run/kea/kea-ppp.json <<'JSON'
{ "Dhcp6": {
  "interfaces-config": { "interfaces": [ "ppp0" ] },
  "lease-database": { "type": "memfile", "persist": false },
  "valid-lifetime": 600,
  "preferred-lifetime": 300,
  "subnet6": [ {
      "id": 2,
      "subnet": "2001:db8:5678::/48",
      "pd-pools": [ { "prefix": "2001:db8:5678::", "prefix-len": 48, "delegated-len": 56 } ],
      "interface": "ppp0"
  } ]
} }
JSON
(
	while [ -d /proc/$qemu ]; do
		if [ ! -e /run/kea/ppp.pid ] &&
			ip -6 -o addr show dev ppp0 scope link 2>/dev/null | grep -v tentative | grep -q fe80; then
			# kea, given a point-to-point link, binds the address of its *peer*
			# -- `inet6 <ours> peer <theirs>` -- and fails; an ordinary
			# link-local of the concentrator's own is one it can bind.
			ip -6 addr add fe80::1/64 dev ppp0 nodad 2>/dev/null
			ip -o addr show dev ppp0 > /run/kea/ppp0.addr 2>&1
			kea-dhcp6 -c /run/kea/kea-ppp.json > /run/kea/kea-ppp.log 2>&1 &
			echo $! > /run/kea/ppp.pid
		fi
		sleep 2
	done
) &
say "pppoe-server $(dpkg-query -W -f='${Version}' pppoe 2>/dev/null) on tap1, plugin ${plugin:-none}"
# A TCP flow from the home to the ISP for flow offload (0319): a server on
# 192.0.2.1:8099 that sends a byte a second for 30 s per connection, and a
# client in the home that keeps one open, reconnecting while qemu lives. ICMP is
# never offloaded, so the ping below cannot show it. Both end with qemu.
cat > /run/flow.py <<'FLOW'
import socket, sys, time
if sys.argv[1] == "serve":
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("192.0.2.1", 8099))
    listener.listen(4)
    while True:
        conn, _ = listener.accept()
        try:
            for _ in range(30):
                conn.sendall(b".")
                time.sleep(1)
        except OSError:
            pass
        conn.close()
else:
    conn = socket.create_connection(("192.0.2.1", 8099), timeout=5)
    conn.settimeout(5)
    while conn.recv(16):
        pass
FLOW
timeout 1900 python3 /run/flow.py serve > /run/flow-serve.log 2>&1 &
flow_server=$!
(
	while [ -d /proc/$qemu ]; do
		ip netns exec home timeout 40 python3 /run/flow.py connect > /dev/null 2>&1 || sleep 5
	done
) &
# The home's host asks every five seconds while qemu lives, and the first answer
# each way is kept: when, and from which address.
(
	v4= v6=
	while [ -d /proc/$qemu ] && { [ -z "$v4" ] || [ -z "$v6" ]; }; do
		[ -n "$v4" ] || ! ip netns exec home ping -c 1 -W 1 192.0.2.1 > /dev/null 2>&1 ||
			{ v4=$(date +%T); echo "v4 $v4"; }
		[ -n "$v6" ] || ! ip netns exec home ping -6 -c 1 -W 1 2001:db8:aaaa:ffff::1 > /dev/null 2>&1 ||
			{ v6=$(date +%T); echo "v6 $v6 from $(ip netns exec home ip -6 -o addr show dev tap2 scope global | awk '{print $4}' | tr '\n' ' ')"; }
		sleep 5
	done
) > /run/home.log 2>&1 &
wait $qemu
ran=$?
kill $kea $ac $capture $icmp0 $icmp2 $flow_server $(cat /run/radvd.pid 2>/dev/null) \
	$(cat /run/kea/ppp.pid 2>/dev/null) 2>/dev/null
wait $kea 2>/dev/null
wait $ac 2>/dev/null
pkill -f '^pppd .*rp-pppoe' 2>/dev/null
say "qemu left with $ran"
[ "$ran" -eq 0 ] || say "VERDICT bad: qemu did not leave cleanly"
grep -iE 'error|fail|DHCP6_LEASE_PD|ADVERTISE_PD|leases' /run/kea/kea.log 2>/dev/null | head -6 |
	sed 's/^[^]]*] //' | cut -c1-400 | sed 's/^/  kea: /' >> "$out"
tail -8 /run/ac.log /run/ac-pppd.log 2>/dev/null | cut -c1-200 | sed 's/^/  concentrator: /' >> "$out"
say "the tunnel's far end: $(wg show wgo latest-handshakes 2>/dev/null | awk '{print ($2 > 0 ? "a handshake" : "no handshake")}'), $(wg show wgo transfer 2>/dev/null | awk '{print $2" bytes in"}')"
if grep -q 'delegated over the session after .*: nothing' /verdict/console 2>/dev/null; then
	say "  the concentrator's kea on ppp0: $([ -e /run/kea/ppp.pid ] && echo started || echo never started)"
	cut -c1-160 /run/kea/ppp0.addr 2>/dev/null | sed 's/^/  ppp0 here: /' >> "$out"
	grep -iE 'error|fail|warn|LEASE|ADVERT|SOLICIT|socket' /run/kea/kea-ppp.log 2>/dev/null | head -6 |
		sed 's/^[^]]*] //' | cut -c1-200 | sed 's/^/  kea-ppp: /' >> "$out"
fi
# The home's verdict is this machine's to give: the guest cannot see its host.
say "the home reached the ISP: $(tr '\n' ';' < /run/home.log 2>/dev/null)"
if ! grep -q '^v4 ' /run/home.log 2>/dev/null || ! grep -q '^v6 ' /run/home.log 2>/dev/null; then
	ip netns exec home sh -c 'ip -o addr show dev tap2; ip route; ip -6 route' 2>&1 |
		cut -c1-160 | sed 's/^/  home: /' >> "$out"
	grep -m 6 'echo' /run/icmp2.txt 2>/dev/null | cut -c1-160 | sed 's/^/  on the home tap: /' >> "$out"
	grep -m 6 'echo' /run/icmp0.txt 2>/dev/null | cut -c1-160 | sed 's/^/  on the ISP tap: /' >> "$out"
fi
grep -q '^v4 ' /run/home.log 2>/dev/null ||
	say "VERDICT bad: the home's host never reached 192.0.2.1 through the router's masquerade"
grep -q '^v6 .* from 2001:db8:1234:' /run/home.log 2>/dev/null ||
	say "VERDICT bad: the home's host never reached the ISP from the delegated prefix"
if grep -q 'delegated on isp6 after .*: nothing' /verdict/console 2>/dev/null; then
	grep -m 8 -E 'solicit|advertise|request|reply' /run/dhcp6.txt 2>/dev/null | cut -c1-700 |
		sed 's/^/  wire: /' >> "$out"
fi
grep -q 'GUEST-END' /verdict/console 2>/dev/null ||
	{ tail -30 /verdict/console >> "$out"; say "VERDICT bad: the guest never finished"; exit 0; }
sed -n '/GUEST-BEGIN/,/GUEST-END/p' /verdict/console | tr -d '\r' | grep -v 'GUEST-' >> "$out"
if grep -q "^VERDICT bad" "$out" || [ "$(grep -c "^VERDICT ok" "$out")" -ne 2 ]; then
	say "VERDICT bad"
else
	say "VERDICT ok"
fi
exit 0
