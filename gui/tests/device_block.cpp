/*
 * device_block.cpp -- the configuration text the hardware editor writes.
 *
 * WHY THIS EXISTS
 *   A form with thirty fields writes a block with as many keys, and the two
 *   ways that goes wrong are both silent. A default written out as though the
 *   operator had chosen it turns "netcfgd does not manage this" into a
 *   decision nobody made; a sub-block emitted empty is not nothing --
 *   `ethtool { }` compiles to a settings object, and netcfgd then has an
 *   opinion about a NIC nobody asked it to touch.
 *
 * WHAT IT DOES NOT DO
 *   It does not compile the text. That needs netcfgd, and `gui_wifi.sh` is
 *   where this editor meets a daemon.
 */
#include "../src/device_dialog.h"

#include <QCoreApplication>
#include <QString>
#include <cstdio>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "device_block: %-58s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

int main(int argc, char **argv)
{
	QCoreApplication app(argc, argv);

	/* A device with nothing said about it. The block exists -- somebody
	 * pressed save -- and says nothing, which is the honest rendering of a
	 * form nobody filled in. */
	{
		ncfg_device_config bare;
		const QString block = ncfg_device_block(QStringLiteral("eth0"), bare);
		check(block.contains(QStringLiteral("device eth0 {")), "the block names the device");
		check(!block.contains(QStringLiteral("managed")),
		    "and does not restate `managed`, which is true unless said otherwise");
		check(!block.contains(QStringLiteral("ethtool")),
		    "and writes no ethtool block when nothing in it was set");
		check(!block.contains(QStringLiteral("wifi")),
		    "and no wifi block on a device that has no radio");
	}

	/* The hardware keys, which is what this editor exists for. */
	{
		ncfg_device_config settings;
		settings.mtu = 9000;
		settings.mac = QStringLiteral("02:00:00:00:00:01");
		settings.autoneg = 1;
		settings.speed = 1000;
		settings.duplex = QStringLiteral("full");
		settings.wol = QStringLiteral("g");
		settings.gro = 2;
		settings.rx_ring = 4096;
		const QString block = ncfg_device_block(QStringLiteral("eth0"), settings);

		check(block.contains(QStringLiteral("\tmtu = 9000")), "the mtu is written");
		check(block.contains(QStringLiteral("mac = \"02:00:00:00:00:01\"")),
		    "and the mac address");
		check(block.contains(QStringLiteral("ethtool {")), "and an ethtool block");
		check(block.contains(QStringLiteral("autoneg = \"on\"")), "with the toggles on it");
		check(block.contains(QStringLiteral("gro = \"off\"")),
		    "including one turned off, which is not the same as left alone");
		check(block.contains(QStringLiteral("speed = 1000")) &&
		        block.contains(QStringLiteral("duplex = \"full\"")) &&
		        block.contains(QStringLiteral("wol = \"g\"")) &&
		        block.contains(QStringLiteral("rx_ring = 4096")),
		    "and the settings that are not toggles");
		/* A toggle left alone writes nothing: "leave this one alone" is a
		 * different instruction from "turn it off", and writing `unmanaged`
		 * everywhere would bury the two the operator did choose. */
		check(!block.contains(QStringLiteral("gso")),
		    "a toggle left alone is not written at all");
	}

	/* Handing a device to something else, which is the one thing here that
	 * changes what netcfgd does rather than how the hardware behaves. */
	{
		ncfg_device_config settings;
		settings.managed = false;
		settings.on_unmanage = QStringLiteral("clear");
		const QString block = ncfg_device_block(QStringLiteral("eth1"), settings);
		check(block.contains(QStringLiteral("managed = false")),
		    "an unmanaged device says so");
		check(block.contains(QStringLiteral("on_unmanage = \"clear\"")),
		    "and says what to do on the way out");

		/* And `leave` is the default, so it is not written -- the block says
		 * what is unusual and nothing else. */
		settings.on_unmanage = QStringLiteral("leave");
		check(!ncfg_device_block(QStringLiteral("eth1"), settings)
		           .contains(QStringLiteral("on_unmanage")),
		    "but not when it is the default");
	}

	/* The radio half, written only for a device that has one. */
	{
		ncfg_device_config settings;
		settings.has_wifi = true;
		settings.wifi_backend = QStringLiteral("wpa_supplicant");
		settings.wifi_autoconnect = false;
		settings.powersave = QStringLiteral("off");
		settings.mac_policy = QStringLiteral("per_network");
		settings.scan_randomization = true;
		settings.regdom = QStringLiteral("SE");
		const QString block = ncfg_device_block(QStringLiteral("wlan0"), settings);

		check(block.contains(QStringLiteral("wifi {")), "a radio gets a wifi block");
		check(block.contains(QStringLiteral("backend = \"wpa_supplicant\"")),
		    "naming what drives it");
		check(block.contains(QStringLiteral("autoconnect = false")),
		    "and autoconnect, which is written both ways because both are choices");
		check(block.contains(QStringLiteral("powersave = \"off\"")) &&
		        block.contains(QStringLiteral("mac_policy = \"per_network\"")) &&
		        block.contains(QStringLiteral("scan_randomization = true")) &&
		        block.contains(QStringLiteral("regdom = \"SE\"")),
		    "and the rest of the radio policy");
	}

	/* THE KINDS, which is what makes a link exist at all.
	 *
	 * A bridge, a bond, a VLAN, a veth pair: each is a link netcfgd creates
	 * rather than finds. The block has to name the kind's own sub-block and
	 * the fields that kind needs, and `physical` has to write nothing --
	 * a real adapter is not a creation. */
	{
		ncfg_device_config physical;
		physical.kind = QStringLiteral("physical");
		check(!ncfg_device_block(QStringLiteral("eth0"), physical)
		           .contains(QStringLiteral("kind")),
		    "a physical device asks for nothing to be created");

		ncfg_device_config bridge;
		bridge.kind = QStringLiteral("bridge");
		bridge.members = QStringLiteral("eth0 eth1");
		bridge.stp = true;
		const QString made = ncfg_device_block(QStringLiteral("br0"), bridge);
		check(made.contains(QStringLiteral("bridge {")), "a bridge gets a bridge block");
		check(made.contains(QStringLiteral("members = [\"eth0\", \"eth1\"]")),
		    "with its members as a list");
		check(made.contains(QStringLiteral("stp = true")), "and spanning tree when asked");

		ncfg_device_config bond;
		bond.kind = QStringLiteral("bond");
		bond.members = QStringLiteral("eth2");
		bond.bond_mode = QStringLiteral("802.3ad");
		bond.miimon = 100;
		const QString bonded = ncfg_device_block(QStringLiteral("bond0"), bond);
		check(bonded.contains(QStringLiteral("mode = \"802.3ad\"")),
		    "a bond names its mode, hyphens and dots as the kernel spells them");
		check(bonded.contains(QStringLiteral("miimon = 100")), "and its link check");
		check(!bonded.contains(QStringLiteral("primary")), "and no preferred member unasked");

		ncfg_device_config laptop;
		laptop.kind = QStringLiteral("bond");
		laptop.members = QStringLiteral("eth0 wlan0");
		laptop.bond_mode = QStringLiteral("active-backup");
		laptop.bond_primary = QStringLiteral("eth0");
		check(ncfg_device_block(QStringLiteral("bond0"), laptop)
		          .contains(QStringLiteral("primary = \"eth0\"")),
		    "a bond names the member it goes back to (10.1039)");

		ncfg_device_config vlan;
		vlan.kind = QStringLiteral("vlan");
		vlan.parent = QStringLiteral("eth0");
		vlan.vlan_id = 42;
		const QString tagged = ncfg_device_block(QStringLiteral("eth0.42"), vlan);
		check(tagged.contains(QStringLiteral("parent = \"eth0\"")) &&
		        tagged.contains(QStringLiteral("id = 42")),
		    "a vlan names its parent and its id");
		/* 802.1Q is the default, so it is not written: the block says what is
		 * unusual. */
		check(!tagged.contains(QStringLiteral("protocol")),
		    "and not the protocol when it is the ordinary one");

		ncfg_device_config veth;
		veth.kind = QStringLiteral("veth");
		veth.peer = QStringLiteral("vv-peer");
		check(ncfg_device_block(QStringLiteral("vv"), veth)
		          .contains(QStringLiteral("veth { peer = \"vv-peer\" }")),
		    "a veth names the other end");

		ncfg_device_config vrf;
		vrf.kind = QStringLiteral("vrf");
		vrf.vrf_table = 100;
		check(ncfg_device_block(QStringLiteral("vrf0"), vrf)
		          .contains(QStringLiteral("vrf { table = 100 }")),
		    "a vrf names the table it owns");

		ncfg_device_config tunnel;
		tunnel.kind = QStringLiteral("tunnel");
		tunnel.tunnel_mode = QStringLiteral("gre");
		tunnel.local = QStringLiteral("192.0.2.1");
		tunnel.remote = QStringLiteral("198.51.100.1");
		const QString piped = ncfg_device_block(QStringLiteral("gre0"), tunnel);
		check(piped.contains(QStringLiteral("mode = \"gre\"")) &&
		        piped.contains(QStringLiteral("local = \"192.0.2.1\"")) &&
		        piped.contains(QStringLiteral("remote = \"198.51.100.1\"")),
		    "a tunnel names its encapsulation and both ends");

		ncfg_device_config dummy;
		dummy.kind = QStringLiteral("dummy");
		check(ncfg_device_block(QStringLiteral("d0"), dummy)
		          .contains(QStringLiteral("kind = \"dummy\"")),
		    "and a dummy says so with the key rather than a block");

		/* **The hardware keys are written beside the kind, not instead of
		 * it.** A bridge with an MTU is ordinary, and a block that dropped one
		 * for the other would be half a device. */
		bridge.mtu = 9000;
		const QString both = ncfg_device_block(QStringLiteral("br0"), bridge);
		check(both.contains(QStringLiteral("bridge {")) &&
		        both.contains(QStringLiteral("mtu = 9000")),
		    "a created link can carry hardware settings too");
	}

	/* WIREGUARD, which is the kind that carries a credential and a list.
	 *
	 * **The private key is a reference and never the material.** netcfgd's
	 * document type cannot hold key material at all -- that is what makes a
	 * document safe to write to /run -- so what the block carries is the name
	 * of something the secret store keeps. A block with a key in it would be
	 * the one thing this whole design forbids. */
	{
		ncfg_device_config wg;
		wg.kind = QStringLiteral("wireguard");
		wg.private_key = QStringLiteral("@secret:wg0");
		wg.listen_port = 51820;
		ncfg_wg_peer_row office;
		office.name = QStringLiteral("office");
		office.public_key = QStringLiteral("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=");
		office.endpoint = QStringLiteral("vpn.example.com:51820");
		office.allowed_ips = QStringLiteral("10.9.0.0/24 192.168.50.0/24");
		office.keepalive = 25;
		office.preshared_key = QStringLiteral("@secret:wg0-psk");
		ncfg_wg_peer_row home;
		home.name = QStringLiteral("home");
		home.public_key = QStringLiteral("aTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=");
		home.allowed_ips = QStringLiteral("10.9.1.0/24");
		wg.peers << office << home;
		const QString block = ncfg_device_block(QStringLiteral("wg0"), wg);

		check(block.contains(QStringLiteral("wireguard {")), "a wireguard device gets a block");
		check(block.contains(QStringLiteral("private_key = \"@secret:wg0\"")),
		    "whose private key is a reference, not a key");
		check(block.contains(QStringLiteral("listen_port = 51820")), "and its listen port");
		check(block.contains(QStringLiteral("peer \"office\" {")) &&
		        block.contains(QStringLiteral("peer \"home\" {")),
		    "with a block per peer");
		check(block.contains(QStringLiteral("public_key = \"xTIBA5rboUvnH4htodjb6e697Qj"
		                                "LERt1NAB4mZqp8Dg=\"")),
		    "each carrying its public key, which is an identity and not a secret");
		check(block.contains(QStringLiteral("allowed_ips = [\"10.9.0.0/24\", "
		                                "\"192.168.50.0/24\"]")),
		    "and its allowed prefixes as a list");
		check(block.contains(QStringLiteral("endpoint = \"vpn.example.com:51820\"")) &&
		        block.contains(QStringLiteral("keepalive = 25")),
		    "and an endpoint and keepalive where it has them");
		check(block.contains(QStringLiteral("preshared_key = \"@secret:wg0-psk\"")),
		    "and a preshared key as a reference too");
		/* The peer without them writes neither: a block restating every
		 * default is one nobody can read for what is unusual. */
		check(block.count(QStringLiteral("endpoint")) == 1,
		    "while the peer with no endpoint writes none");
	}

	/* What another encapsulation left in the rows Geneve does not show. */
	{
		ncfg_device_config tunnel;
		tunnel.kind = QStringLiteral("tunnel");
		tunnel.tunnel_mode = QStringLiteral("geneve");
		tunnel.local = QStringLiteral("192.0.2.1");
		tunnel.remote = QStringLiteral("198.51.100.1");
		tunnel.parent = QStringLiteral("eth0");
		const QString block = ncfg_device_block(QStringLiteral("gnv0"), tunnel);
		check(block.contains(QStringLiteral("remote")) && !block.contains(QStringLiteral("local")) &&
		        !block.contains(QStringLiteral("parent")),
		    "a Geneve tunnel is written with neither a local address nor a parent");
	}
	/* DS-Lite (10.1180): the uplink, and nothing another mode left behind. */
	{
		ncfg_device_config tunnel;
		tunnel.kind = QStringLiteral("tunnel");
		tunnel.tunnel_mode = QStringLiteral("ds-lite");
		tunnel.local = QStringLiteral("192.0.2.1");
		tunnel.parent = QStringLiteral("wan0");
		tunnel.tunnel_key = 7;
		const QString block = ncfg_device_block(QStringLiteral("ds0"), tunnel);
		check(block.contains(QStringLiteral("mode = \"ds-lite\"")) &&
		        block.contains(QStringLiteral("parent = \"wan0\"")) &&
		        !block.contains(QStringLiteral("local")) && !block.contains(QStringLiteral("key")),
		    "a ds-lite tunnel names its uplink, and no end or key of its own");
		tunnel.tunnel_mode = QStringLiteral("464xlat");
		tunnel.remote = QStringLiteral("192.0.2.9");
		tunnel.ttl = 9;
		check(ncfg_device_block(QStringLiteral("clat0"), tunnel).contains(QStringLiteral(
		          "\ttunnel {\n\t\tmode = \"464xlat\"\n\t\tparent = \"wan0\"\n\t}\n")),
		    "  and one for 464xlat its uplink alone");
		tunnel.tunnel_mode = QStringLiteral("map-e");
		tunnel.ttl = 0;
		tunnel.tunnel_rule = QStringLiteral("ealen=16,br=2001:db8::1");
		check(ncfg_device_block(QStringLiteral("map0"), tunnel).contains(QStringLiteral(
		          "\ttunnel {\n\t\tmode = \"map-e\"\n\t\trule = \"ealen=16,br=2001:db8::1\"\n"
		          "\t\tparent = \"wan0\"\n\t}\n")),
		    "  and one for map-e its uplink and the provider's rule");
	}
	/* A tunnel's two pinned values, which had no field until now. */
	{
		ncfg_device_config tunnel;
		tunnel.kind = QStringLiteral("tunnel");
		tunnel.tunnel_mode = QStringLiteral("sit");
		tunnel.ttl = 64;
		tunnel.tunnel_key = 7;
		const QString block = ncfg_device_block(QStringLiteral("sit0"), tunnel);
		check(block.contains(QStringLiteral("ttl = 64")), "a tunnel can pin its ttl");
		check(block.contains(QStringLiteral("key = 7")), "and its key");

		/* Zero is a legal tunnel key and `none` is not zero, which is why the
		 * absent value is -1 and not 0. */
		tunnel.tunnel_key = 0;
		check(ncfg_device_block(QStringLiteral("sit0"), tunnel)
		          .contains(QStringLiteral("key = 0")),
		    "and a key of zero, which is a key and not an absence");
		tunnel.tunnel_key = -1;
		check(!ncfg_device_block(QStringLiteral("sit0"), tunnel)
		           .contains(QStringLiteral("key =")),
		    "while no key at all writes nothing");
	}

	/* PPPOE AND OPENVPN, the two kinds that carry a login.
	 *
	 * Both were refused until this round, and `openvpn` was refused by a name
	 * that never matched -- the document spells the kind `open_vpn` -- which
	 * is the same trap `wire_guard` sprang one round earlier. */
	{
		ncfg_device_config pppoe;
		pppoe.kind = QStringLiteral("pppoe");
		pppoe.parent = QStringLiteral("eth0");
		pppoe.username = QStringLiteral("user@isp.example");
		pppoe.password = QStringLiteral("@secret:isp");
		pppoe.service = QStringLiteral("svc");
		const QString session = ncfg_device_block(QStringLiteral("ppp0"), pppoe);
		check(session.contains(QStringLiteral("pppoe {")), "a pppoe device gets a block");
		check(session.contains(QStringLiteral("parent = \"eth0\"")),
		    "naming the ethernet link it runs over");
		check(session.contains(QStringLiteral("username = \"user@isp.example\"")) &&
		        session.contains(QStringLiteral("password = \"@secret:isp\"")),
		    "and the login, with the password as a reference");
		check(session.contains(QStringLiteral("service = \"svc\"")),
		    "and a service name where the provider needs one");
		check(!session.contains(QStringLiteral("ac =")),
		    "while an access concentrator nobody named is not written");

		ncfg_device_config vpn;
		vpn.kind = QStringLiteral("openvpn");
		vpn.config = QStringLiteral("/etc/openvpn/client.conf");
		const QString tunnel = ncfg_device_block(QStringLiteral("tun0"), vpn);
		check(tunnel.contains(QStringLiteral("openvpn {")), "an openvpn device gets a block");
		check(tunnel.contains(QStringLiteral("config = \"/etc/openvpn/client.conf\"")),
		    "naming the file OpenVPN reads, which netcfgd does not");
		/* Both credentials are optional: a `.ovpn` that carries its own, or a
		 * server that wants none, is the ordinary case. */
		check(!tunnel.contains(QStringLiteral("username")),
		    "and no login where none was given");
	}

	/* TUN AND TAP, the kind netcfgd could not make until it grew one ioctl.
	 *
	 * The block's *name* is the mode -- `tun { }` or `tap { }` -- which is why
	 * the form offers two entries rather than one kind with a mode inside it. */
	{
		ncfg_device_config tun;
		tun.kind = QStringLiteral("tun");
		tun.owner = QStringLiteral("openvpn");
		const QString packets = ncfg_device_block(QStringLiteral("tun0"), tun);
		check(packets.contains(QStringLiteral("tun { owner = \"openvpn\" }")),
		    "a tun device names the mode with the block and the owner inside it");

		ncfg_device_config tap;
		tap.kind = QStringLiteral("tap");
		tap.owner = QStringLiteral("kvm");
		tap.group = QStringLiteral("kvm");
		const QString frames = ncfg_device_block(QStringLiteral("tap0"), tap);
		check(frames.contains(QStringLiteral("tap {")) &&
		        frames.contains(QStringLiteral("owner = \"kvm\"")) &&
		        frames.contains(QStringLiteral("group = \"kvm\"")),
		    "and a tap device is the other block, with both ids");

		/* Neither is required: a device only root attaches to is the kernel's
		 * default, and a block claiming an owner nobody asked for would be
		 * netcfgd deciding who may open it. */
		ncfg_device_config bare;
		bare.kind = QStringLiteral("tun");
		check(ncfg_device_block(QStringLiteral("tun1"), bare)
		          .contains(QStringLiteral("tun { }")),
		    "and one with no owner says so by saying nothing");
	}

	/* QUEUEING, which is the only way an `ifb` device comes into being.
	 *
	 * **There is no `ifb` kind to write, and that is the design.** The config
	 * language refuses `kind = "ifb"` outright: one is synthesised per
	 * interface that asks for `ingress_bandwidth`, because the kernel cannot
	 * queue traffic on the way in -- it is redirected onto an `ifb` where it
	 * has become egress. So what a form can offer is the rate, and netcfgd
	 * makes the device. */
	{
		ncfg_device_config shaped;
		shaped.kind = QStringLiteral("physical");
		shaped.qdisc_kind = QStringLiteral("cake");
		shaped.bandwidth_bits = 20'000'000;
		shaped.ingress_bandwidth_bits = 8'000'000;
		const QString block = ncfg_device_block(QStringLiteral("eth0"), shaped);

		check(block.contains(QStringLiteral("qdisc {")), "a shaped device gets a qdisc block");
		check(block.contains(QStringLiteral("kind = \"cake\"")), "naming the scheduler");
		check(block.contains(QStringLiteral("bandwidth = \"20000kbit\"")),
		    "and the rate going out, in kbit rather than rounded to megabits");
		check(block.contains(QStringLiteral("ingress_bandwidth = \"8000kbit\"")),
		    "and the rate arriving, which is what makes netcfgd build an ifb");

		/* **A rate finer than a kbit is written in bits** (10.613): the form
		 * refused one as unmodelled, because rounding it would have changed
		 * somebody's shaping without saying so. */
		shaped.bandwidth_bits = 1'234'567;
		check(ncfg_device_block(QStringLiteral("eth0"), shaped)
		          .contains(QStringLiteral("bandwidth = \"1234567bit\"")),
		    "a rate that is not a whole kbit is written exactly, in bits");

		/* A scheduler with no rate is ordinary -- `fq_codel` on a link whose
		 * speed nobody knows -- and writes no rate rather than a zero. */
		ncfg_device_config plain;
		plain.qdisc_kind = QStringLiteral("fq_codel");
		const QString bare = ncfg_device_block(QStringLiteral("eth0"), plain);
		check(bare.contains(QStringLiteral("kind = \"fq_codel\"")) &&
		        !bare.contains(QStringLiteral("bandwidth")),
		    "a scheduler with no rate writes no rate");

		/* And no scheduler writes no block at all: an empty `qdisc { }` is not
		 * nothing -- it compiles to a policy, and netcfgd would then have an
		 * opinion about a queue nobody asked it to touch. */
		ncfg_device_config none;
		check(!ncfg_device_block(QStringLiteral("eth0"), none)
		           .contains(QStringLiteral("qdisc")),
		    "and a device with no scheduler gets no qdisc block");
	}

	/* A PORT OF A BRIDGE (10.613): what it joins and the VLANs it carries,
	 * which the dialog refused to save over until it had fields for them. */
	{
		ncfg_device_config port;
		port.master = QStringLiteral("br0");
		ncfg_bridge_vlan_row native;
		native.vids = QStringLiteral("10");
		native.pvid = true;
		native.untagged = true;
		ncfg_bridge_vlan_row trunk;
		trunk.vids = QStringLiteral("20-22");
		port.vlans << native << trunk;
		const QString block = ncfg_device_block(QStringLiteral("eth1"), port);
		check(block.contains(QStringLiteral("\tmaster = \"br0\"\n")),
		    "a port names the bridge it joins");
		check(block.contains(QStringLiteral("\tvlans = [\"10 pvid untagged\", \"20-22\"]")),
		    "and its vlans as the language writes them, a range kept a range");

		/* **Not where the bridge's `members` already says so.** The compiler
		 * turns that list into `master` on each member, so the port reads
		 * back with one; writing it here would state the membership twice
		 * and keep it after the bridge's list dropped the port. */
		port.master_by_members = true;
		check(!ncfg_device_block(QStringLiteral("eth1"), port)
		           .contains(QStringLiteral("master")),
		    "and does not repeat a membership the bridge's own list states");
	}

	/* FOUR-ADDRESS MODE, which a radio needs to be a bridge port -- and which
	 * a save used to drop, because nothing read it (10.613). */
	{
		ncfg_device_config radio;
		radio.has_wifi = true;
		radio.wds = true;
		check(ncfg_device_block(QStringLiteral("wlan0"), radio)
		          .contains(QStringLiteral("\t\twds = true\n")),
		    "a radio in four-address mode keeps it");
		radio.wds = false;
		check(!ncfg_device_block(QStringLiteral("wlan0"), radio)
		           .contains(QStringLiteral("wds")),
		    "and one not in it says nothing about it");
	}

	/* THE NAME, which is the link's name and the drop-in's filename. */
	{
		check(ncfg_device_name_refusal(QStringLiteral("br0")).isEmpty(),
		    "an ordinary name is accepted");
		check(ncfg_device_name_refusal(QStringLiteral("eth0.42")).isEmpty(),
		    "and so is a vlan's dotted one");
		check(!ncfg_device_name_refusal(QString()).isEmpty(), "an empty name is refused");
		check(!ncfg_device_name_refusal(QStringLiteral("a-very-long-name0")).isEmpty(),
		    "a name past the kernel's fifteen characters is refused");
		check(!ncfg_device_name_refusal(QStringLiteral("two words")).isEmpty(),
		    "a name with a space is refused");
		check(!ncfg_device_name_refusal(QStringLiteral("../etc/x")).isEmpty(),
		    "and one that would make the drop-in's name a path");
	}

	/* A modem's SIM PIN (10.1045): its secret by name, never a value, and
	 * nothing at all where none is set. */
	{
		ncfg_device_config modem;
		modem.has_modem = true;
		modem.apn = QStringLiteral("im.cxn");
		modem.sim_pin = QStringLiteral("simpin");
		const QString with = ncfg_device_block(QStringLiteral("wwan0"), modem);
		check(with.contains(QStringLiteral("\t\tpin = \"@secret:simpin\"")),
		    "a SIM's PIN is written as its secret's reference");
		modem.sim_pin.clear();
		check(!ncfg_device_block(QStringLiteral("wwan0"), modem).contains(QStringLiteral("pin")),
		    "  and no PIN is written where none is set");
	}

	/* Whose nameservers a modem's interface takes (10.1103): a choice is
	 * written, and following the default writes nothing, so a later default
	 * reaches the device. */
	{
		ncfg_device_config modem;
		modem.has_modem = true;
		modem.apn = QStringLiteral("im.cxn");
		check(!ncfg_device_block(QStringLiteral("wwan0"), modem).contains(QStringLiteral("resolvers")),
		    "a modem following the default writes no resolvers");
		modem.resolvers = QStringLiteral("context");
		check(ncfg_device_block(QStringLiteral("wwan0"), modem)
		          .contains(QStringLiteral("\t\tresolvers = \"context\"")),
		    "  and the context's, chosen, is written");
		modem.resolvers = QStringLiteral("lease");
		check(ncfg_device_block(QStringLiteral("wwan0"), modem)
		          .contains(QStringLiteral("\t\tresolvers = \"lease\"")),
		    "  and so is the lease's, chosen, apart from the default it equals today");
		check(!ncfg_device_block(QStringLiteral("wwan0"), modem).contains(QStringLiteral("roaming")),
		    "a modem following the default writes no roaming (10.1197)");
		modem.roaming = QStringLiteral("no");
		check(ncfg_device_block(QStringLiteral("wwan0"), modem)
		          .contains(QStringLiteral("\t\troaming = false")),
		    "  and one kept from it does");
		modem.roaming = QStringLiteral("yes");
		check(ncfg_device_block(QStringLiteral("wwan0"), modem)
		          .contains(QStringLiteral("\t\troaming = true")),
		    "  and one allowed it by choice");
	}

	/* `auto` is what an absent backend compiles to, so it is not written as
	 * though chosen; a backend that is chosen is. */
	{
		ncfg_device_config radio;
		radio.has_wifi = true;
		radio.wifi_backend = QStringLiteral("auto");
		check(!ncfg_device_block(QStringLiteral("wlan0"), radio).contains(QStringLiteral("backend")),
		    "a radio on auto writes no backend");
		radio.wifi_backend.clear();
		check(!ncfg_device_block(QStringLiteral("wlan0"), radio).contains(QStringLiteral("backend")),
		    "  nor one that never said");
		radio.wifi_backend = QStringLiteral("netcfgd");
		check(ncfg_device_block(QStringLiteral("wlan0"), radio)
		          .contains(QStringLiteral("backend = \"netcfgd\"")),
		    "  and netcfgd's own station, chosen, is written");
	}

	if (failures == 0) {
		fprintf(stderr, "device_block: all checks passed\n");
	} else {
		fprintf(stderr, "device_block: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
