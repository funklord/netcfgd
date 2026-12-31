/*
 * access_point_block.cpp -- the configuration the access point editor writes.
 *
 * WHY THIS EXISTS
 *   An access point is the one block here that carries a credential, a station
 *   list and a radio all at once, and each of the three has a way of being
 *   wrong that a screenshot cannot show: a passphrase written as itself rather
 *   than as a reference, a station list emptied on save, a default stated as
 *   though somebody had chosen it.
 */
#include "../src/access_point_dialog.h"

#include <QCoreApplication>
#include <QString>
#include <cstdio>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "access_point_block: %-52s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

int main(int argc, char **argv)
{
	QCoreApplication app(argc, argv);

	{
		ncfg_access_point_config home;
		home.id = QStringLiteral("Home");
		home.device = QStringLiteral("wlan0");
		home.security = QStringLiteral("psk");
		home.credential = QStringLiteral("@secret:ap");
		home.band = QStringLiteral("5");
		home.channel = 36;
		home.regdom = QStringLiteral("SE");
		const QString block = ncfg_access_point_block(home);

		check(block.contains(QStringLiteral("access_point \"Home\" {")),
		    "the block is named for the network it broadcasts");
		check(block.contains(QStringLiteral("device = \"wlan0\"")), "and names the radio");
		check(block.contains(QStringLiteral("psk = \"@secret:ap\"")),
		    "with the passphrase as a reference, never as itself");
		check(block.contains(QStringLiteral("channel = 36")) &&
		        block.contains(QStringLiteral("band = \"5\"")) &&
		        block.contains(QStringLiteral("regdom = \"SE\"")),
		    "and the channel, band and country it was given");
		/* `hidden = false` is what an access point does unless somebody says
		 * otherwise, and stating it would bury the one that is hidden. */
		check(!block.contains(QStringLiteral("hidden")),
		    "and says nothing about hiding, which is the default");
		check(!block.contains(QStringLiteral("isolate_stations")),
		    "nor about keeping its stations apart, which is not either");
		check(!block.contains(QStringLiteral("access_control")),
		    "and writes no station list when it talks to everyone");
	}

	/* An open access point names no credential at all -- not an empty one,
	 * which would be a `psk` block with nothing in it. */
	{
		ncfg_access_point_config guest;
		guest.id = QStringLiteral("Guest");
		guest.device = QStringLiteral("wlan0");
		guest.security = QStringLiteral("open");
		guest.hidden = true;
		guest.isolate_stations = true;
		guest.join_button = true;
		const QString block = ncfg_access_point_block(guest);
		check(block.contains(QStringLiteral("open = true")), "an open network says so");
		check(!block.contains(QStringLiteral("psk")), "and carries no passphrase key");
		check(block.contains(QStringLiteral("hidden = true")),
		    "and a hidden one says that too, because it is not the default");
		check(block.contains(QStringLiteral("isolate_stations = true")),
		    "and a guest network keeping its stations apart says so (10.648)");
		check(block.contains(QStringLiteral("\tjoin_button = true")),
		    "and one that takes a device by its button (10.1183)");
	}

	/* A RADIUS access point (10.952): the server, a port only where it is
	 * not the default, the secret's reference, and each VLAN to its bridge
	 * -- and never `open = true`. */
	{
		ncfg_access_point_config office;
		office.id = QStringLiteral("Office");
		office.device = QStringLiteral("wlan0");
		office.security = QStringLiteral("radius");
		office.credential = QStringLiteral("@secret:office-radius");
		office.radius_server = QStringLiteral("192.0.2.5");
		office.radius_vlans = QStringLiteral("10=br-staff 20=br-guest");
		QString block = ncfg_access_point_block(office);
		check(block.contains(QStringLiteral("\t\tradius {\n\t\t\tserver = \"192.0.2.5\"\n"
		                                    "\t\t\tsecret = \"@secret:office-radius\"\n")),
		    "a RADIUS access point names its server and its secret's reference");
		check(block.contains(QStringLiteral("vlan \"10\" { bridge = \"br-staff\" }")) &&
		        block.contains(QStringLiteral("vlan \"20\" { bridge = \"br-guest\" }")),
		    "  and each VLAN with its bridge");
		check(!block.contains(QStringLiteral("port")),
		    "  and no port where it asks the default");
		check(!block.contains(QStringLiteral("open")) && !block.contains(QStringLiteral("psk")),
		    "  and is never written back as an open one");
		office.radius_port = 11812;
		block = ncfg_access_point_block(office);
		check(block.contains(QStringLiteral("\t\t\tport = 11812\n")), "  and a port it states");
	}

	/* 10.954: one taking the estate's logins -- its certificate's reference
	 * and its VLANs, and no server, port or secret of its own. */
	{
		ncfg_access_point_config office;
		office.id = QStringLiteral("Office");
		office.device = QStringLiteral("wlan0");
		office.security = QStringLiteral("login");
		office.credential = QStringLiteral("@secret:office-cert");
		office.radius_server = QStringLiteral("192.0.2.5");
		office.radius_port = 11812;
		office.radius_vlans = QStringLiteral("10=br-staff");
		const QString block = ncfg_access_point_block(office);
		check(block.contains(QStringLiteral("\t\tlogin {\n\t\t\tcertificate = "
		                                    "\"@secret:office-cert\"\n"
		                                    "\t\t\tvlan \"10\" { bridge = \"br-staff\" }\n")),
		    "a login access point names its certificate's reference and its VLAN");
		check(!block.contains(QStringLiteral("server")) && !block.contains(QStringLiteral("port")) &&
		        !block.contains(QStringLiteral("radius")) && !block.contains(QStringLiteral("open")),
		    "  and no server, port or RADIUS block, and is never written as open");
	}

	/* The station list, which is the half a save can silently empty. */
	{
		ncfg_access_point_config gated;
		gated.id = QStringLiteral("Lab");
		gated.device = QStringLiteral("wlan0");
		gated.security = QStringLiteral("owe");
		gated.acl_policy = QStringLiteral("deny");
		gated.stations = QStringLiteral("00:11:22:33:44:55 66:77:88:99:aa:bb");
		const QString block = ncfg_access_point_block(gated);
		check(block.contains(QStringLiteral("owe = true")),
		    "an OWE network says so rather than looking open");
		check(block.contains(QStringLiteral("access_control {")),
		    "a station list gets an access_control block");
		check(block.contains(QStringLiteral("deny = [\"00:11:22:33:44:55\", "
		                                "\"66:77:88:99:aa:bb\"]")),
		    "naming the policy and every station on it");
	}

	/* Width, reports, steering and wds (10.607): each written only where it
	 * says something, and steering as one block naming its triggers. */
	{
		ncfg_access_point_config shaped;
		shaped.id = QStringLiteral("Wide");
		shaped.device = QStringLiteral("wlan0");
		shaped.security = QStringLiteral("open");
		shaped.width = 80;
		shaped.neighbour_reports = true;
		shaped.steering = true;
		shaped.steering_signal = -75;
		shaped.steering_band = true;
		shaped.wds = true;
		const QString block = ncfg_access_point_block(shaped);
		check(block.contains(QStringLiteral("width = 80")), "a stated width is written");
		check(block.contains(QStringLiteral("neighbour_reports = true")),
		    "and neighbour reports");
		check(block.contains(QStringLiteral("steering { signal = -75; band = true }")),
		    "and steering, as one block with both triggers");
		check(block.contains(QStringLiteral("wds = true")), "and wds");

		shaped.fast_roaming = true;
		shaped.mobility_domain = QStringLiteral("a1b2");
		shaped.roaming_key = QStringLiteral("@secret:ft");
		shaped.neighbours << qMakePair(QStringLiteral("02:00:00:00:09:00"), 36)
		                  << qMakePair(QStringLiteral("02:00:00:00:0a:00"), -1);
		const QString roaming = ncfg_access_point_block(shaped);
		check(roaming.contains(QStringLiteral("fast_roaming = true")) &&
		        roaming.contains(QStringLiteral("mobility_domain = \"a1b2\"")) &&
		        roaming.contains(QStringLiteral("roaming_key = \"@secret:ft\"")),
		    "fast roaming is written with its domain and its key's reference (10.612)");
		check(roaming.contains(QStringLiteral("neighbour \"02:00:00:00:09:00\" { channel = 36 }")) &&
		        roaming.contains(QStringLiteral("neighbour \"02:00:00:00:0a:00\" { }")),
		    "  and each neighbour, with its channel where it has one");

		ncfg_access_point_config plain;
		plain.id = QStringLiteral("Plain");
		plain.device = QStringLiteral("wlan0");
		plain.security = QStringLiteral("open");
		const QString bare = ncfg_access_point_block(plain);
		check(!bare.contains(QStringLiteral("width")) &&
		        !bare.contains(QStringLiteral("neighbour_reports")) &&
		        !bare.contains(QStringLiteral("steering")) &&
		        !bare.contains(QStringLiteral("wds")),
		    "and an access point that sets none of them states none of them");
	}

	if (failures == 0) {
		fprintf(stderr, "access_point_block: all checks passed\n");
	} else {
		fprintf(stderr, "access_point_block: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
