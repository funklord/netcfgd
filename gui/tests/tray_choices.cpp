/*
 * tray_choices.cpp -- what the tray's `Connect to` submenu offers.
 *
 * The menu itself needs a notification host, which no machine this builds on
 * has (tray_icon.cpp says how that was measured). `ncfg_tray::choices` is the
 * part that decides what the menu says, and it needs nothing: a scan and the
 * network the radio is on go in, entries come out.
 *
 * The rule itself is the client library's and is tested there
 * (client_test's join choices); this holds the tray's conversion to it, so
 * that a row losing a field on the way down shows up here.
 */

#include "../src/portal_words.h"
#include "../src/tray.h"

#include <QApplication>

#include <cstdio>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "tray_choices: %-60s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static ncfg_access_point_row point(const char *bssid, const char *display, const char *configured,
                                   int signal)
{
	ncfg_access_point_row row;
	row.bssid = QString::fromLatin1(bssid);
	row.name = QString::fromLatin1(display);
	row.named = *display != '\0';
	row.display = row.named ? row.name : QStringLiteral("(hidden)");
	row.configured = QString::fromLatin1(configured);
	row.signal = signal;
	return row;
}

int main(int argc, char **argv)
{
	QApplication application(argc, argv);

	const QList<ncfg_access_point_row> scanned = {
		point("02:00:00:00:00:01", "Cafe", "", -40),
		point("02:00:00:00:00:02", "Home", "home", -70),
		point("02:00:00:00:00:03", "Home", "home", -50),
		point("02:00:00:00:00:04", "Office", "office", -60),
	};

	const QList<ncfg_tray_choice> found = ncfg_tray::choices(scanned, QStringLiteral("office"));

	/* An access point nothing names has no id to join by, and offering it
	 * would be offering a click that can only be refused. */
	bool cafe = false;
	for (const ncfg_tray_choice &choice : found) {
		if (choice.label == QStringLiteral("Cafe")) {
			cafe = true;
		}
	}
	check(!cafe, "an access point no network names is not offered");
	check(found.size() == 2, "two access points carrying one network are one entry");
	check(found.size() == 2 && found.at(0).network == QStringLiteral("home"),
	    "the strongest is first");
	check(found.size() == 2 && found.at(0).signal == -50,
	    "a merged entry carries the strongest signal heard");
	check(found.size() == 2 && !found.at(0).current && found.at(1).current,
	    "the network the radio is on is the one ticked");

	const QList<ncfg_tray_choice> unasked = ncfg_tray::choices(scanned, QString());
	bool ticked = false;
	for (const ncfg_tray_choice &choice : unasked) {
		ticked = ticked || choice.current;
	}
	check(!ticked, "with no current network, nothing is ticked");

	/* Two blocks for one SSID -- a passphrase and an enterprise login, say. */
	QList<ncfg_access_point_row> corp;
	corp.append(point("02:00:00:00:00:05", "Corp", "corp-psk", -55));
	corp.append(point("02:00:00:00:00:06", "Corp", "corp-eap", -45));
	const QList<ncfg_tray_choice> twins = ncfg_tray::choices(corp, QString());
	check(twins.size() == 2 && twins.at(0).label != twins.at(1).label,
	    "two networks with one name read differently");
	check(twins.size() == 2 && twins.at(0).label.contains(QStringLiteral("corp-eap")),
	    "and the difference is the id");

	const QList<ncfg_tray_choice> hidden =
	    ncfg_tray::choices({ point("02:00:00:00:00:07", "", "attic", -65) }, QString());
	check(hidden.size() == 1 && hidden.at(0).label == QStringLiteral("attic"),
	    "a network the scan has no name for is labelled by its id");

	check(ncfg_tray::choices({}, QString()).isEmpty(), "an empty scan offers nothing");

	/* Below the saved ones, the SSIDs nothing names: `ncfg_new_choices`,
	 * whose rule client_test holds. What is checked here is that every
	 * field the rule reads survives the conversion -- the SSID, and the three
	 * flags that decide what the dialog asks and whether it is offered. */
	QList<ncfg_access_point_row> around = scanned;
	around[0].ssid = QStringLiteral("43616665");
	around[0].secured = true;
	around[1].ssid = around[2].ssid = QStringLiteral("486f6d65");
	around[3].ssid = QStringLiteral("4f6666696365");
	ncfg_access_point_row library = point("02:00:00:00:00:08", "Library", "", -62);
	library.ssid = QStringLiteral("4c696272617279");
	library.secured = true;
	library.enterprise = true;
	around.append(library);
	ncfg_access_point_row owe = point("02:00:00:00:00:09", "Quiet", "", -30);
	owe.ssid = QStringLiteral("5175696574");
	owe.owe = true;
	around.append(owe);

	const QList<ncfg_tray_new_choice> heard = ncfg_tray::new_choices(around);
	check(heard.size() == 3, "the unsaved SSIDs are offered");
	check(heard.size() == 3 && heard.at(0).label == QStringLiteral("Quiet") && heard.at(0).owe &&
	          !heard.at(0).secured,
	    "an OWE one among them, saying so");
	check(heard.size() == 3 && heard.at(1).label == QStringLiteral("Cafe") &&
	          heard.at(1).ssid == QStringLiteral("43616665"),
	    "by name, carrying the SSID the dialog sends");
	check(heard.size() == 3 && heard.at(1).secured && !heard.at(1).enterprise &&
	          !heard.at(1).owe,
	    "a passphrase network says so");
	check(heard.size() == 3 && heard.at(2).enterprise, "and an 802.1X one says so");
	check(ncfg_tray::new_choices({}).isEmpty(), "an empty scan offers nothing new");

	/* What the tray says unasked when the network moves. */
	auto at = [](ncfg_rung_t rung, const char *label) {
		ncfg_connectivity_row row;
		row.rung = rung;
		row.label = QString::fromLatin1(label);
		return row;
	};
	const ncfg_connectivity_row off = at(ncfg_rung_offline, "");
	const ncfg_connectivity_row home_local = at(ncfg_rung_local, "home");
	const ncfg_connectivity_row home = at(ncfg_rung_routed, "home");
	const ncfg_connectivity_row home_probed = at(ncfg_rung_online, "home");
	const ncfg_connectivity_row elsewhere = at(ncfg_rung_routed, "cafe");
	check(ncfg_tray::notice_for(off, home) == QStringLiteral("Connected to home."),
	    "joining says where");
	check(ncfg_tray::notice_for(off, home_local).isEmpty(),
	    "the second a lease takes is not news");
	check(ncfg_tray::notice_for(home_local, home) == QStringLiteral("Connected to home."),
	    "and the route after it is");
	check(ncfg_tray::notice_for(home, elsewhere) == QStringLiteral("Connected to cafe."),
	    "moving to another network is said");
	check(ncfg_tray::notice_for(home, home_probed).isEmpty() &&
	          ncfg_tray::notice_for(home_probed, home).isEmpty(),
	    "a probe confirming the route is not a change");
	check(ncfg_tray::notice_for(home, home_local).contains(QStringLiteral("no default route")),
	    "losing the route on a network is said");
	check(ncfg_tray::notice_for(home, off) == QStringLiteral("Disconnected from home."),
	    "and losing the network, naming it");
	check(ncfg_tray::notice_for(home_local, off) == QStringLiteral("Disconnected from home."),
	    "from a network with no route too");
	check(ncfg_tray::notice_for(off, off).isEmpty() && ncfg_tray::notice_for(home, home).isEmpty(),
	    "and nothing when nothing moved");

	/* The line at the top of the menu, where the daemon names no link: it
	 * does that wherever no default route runs (10.777), and the line said
	 * "offline" for a machine with an address on a network. */
	{
		ncfg_link_row office;
		office.name = QStringLiteral("office");
		office.state = QStringLiteral("down");
		check(!ncfg_tray::vpn_is_on(office.name, QStringLiteral("wireguard"), {}),
		      "a VPN with no link is off");
		check(!ncfg_tray::vpn_is_on(office.name, QStringLiteral("wireguard"), { office }),
		      "and one whose link is down");
		office.state = QStringLiteral("up");
		check(ncfg_tray::vpn_is_on(office.name, QStringLiteral("wireguard"), { office }),
		      "one whose link is up is on");
		check(!ncfg_tray::vpn_is_on(office.name, QStringLiteral("xfrm"), { office }),
		      "but an IPsec one once its connection brought an address");
		/* One held off where this machine is (10.1186) says why, in the menu. */
		ncfg_device_row work;
		bool            refused = false;
		work.said = QStringLiteral("ended refused: Login failed.");
		check(ncfg_vpn_said_shown(work, &refused) == QStringLiteral("Login failed.") && refused,
		    "a workplace's VPN turned down says why, and waits for somebody");
		work.said = QStringLiteral("waiting: no answer");
		check(ncfg_vpn_said_shown(work, &refused).contains(QStringLiteral("no answer")) && !refused,
		    "  and one still trying says what it waits for");
		work.said = QStringLiteral("up");
		check(ncfg_vpn_said_shown(work).isEmpty(), "  and one that is up says nothing more");
		check(ncfg_link_held_off_shown(office).isEmpty(), "one that is on says nothing more");
		office.held_off = QStringLiteral("place");
		office.held_off_at = QStringLiteral("Home");
		check(ncfg_link_held_off_shown(office) == QStringLiteral("not needed at Home"),
		      "one not wanted here says where it is");
		office.held_off = QStringLiteral("sign_in");
		check(ncfg_link_held_off_shown(office) == QStringLiteral("waits until Home is signed in"),
		      "and one waiting for a sign-in says that");
	}
	check(ncfg_tray::line_for(at(ncfg_rung_local, "")) ==
	          QStringLiteral("connected, no default route"),
	    "an address and no route, with no link named, is not offline");
	check(ncfg_tray::line_for(at(ncfg_rung_routed, "")) == QStringLiteral("connected"),
	    "nor is routed with none named, which an address requirement gives");
	check(ncfg_tray::line_for(off) == QStringLiteral("offline"), "offline still is");
	check(ncfg_tray::line_for(home_local) == QStringLiteral("home -- no default route"),
	    "and a named link keeps its name");

	/* The radio's line, which the wifi tab draws: a radio switched off says
	 * so, because otherwise it reads as one in range of nothing. */
	ncfg_wifi_status_row status;
	status.interface = QStringLiteral("wlan0");
	status.state = QStringLiteral("DISCONNECTED");
	check(!status.summary().contains(QStringLiteral("rfkill")),
	    "a radio that is on says nothing of rfkill");
	status.blocked = QStringLiteral("the radio is switched off at phy0 in software, which "
	                                "`rfkill unblock wifi` clears");
	check(status.summary().contains(QStringLiteral("rfkill unblock wifi")),
	    "and one switched off says what clears it");
	check(!status.summary().contains(QStringLiteral("gave up")),
	    "a radio the supplicant has not given up on says nothing of it");
	/* A router's links cell: what an upstream delegated, said as such. */
	ncfg_link_row wan;
	wan.addresses = QStringLiteral("192.0.2.1/24");
	check(ncfg_link_addresses_shown(wan) == QStringLiteral("192.0.2.1/24"),
	    "a link with nothing delegated shows its addresses");
	wan.delegated = QStringLiteral("2001:db8:1234::/56");
	check(ncfg_link_addresses_shown(wan) ==
	          QStringLiteral("192.0.2.1/24; delegated 2001:db8:1234::/56"),
	    "and one with a delegation says what was delegated");

	status.given_up = QStringList() << QStringLiteral("Office");
	check(status.summary().contains(QStringLiteral("gave up on Office")),
	    "and one that has names the network");
	/* netcfgd's own station, which has no supplicant to give up: its own
	 * sentence is the reason, and joined it is only who holds the radio. */
	{
		ncfg_wifi_status_row own;
		own.interface = QStringLiteral("wlan0");
		own.state = QStringLiteral("DISCONNECTED");
		check(!own.summary().contains(QStringLiteral("own station")),
		    "a radio the supplicant holds says nothing of netcfgd's own station");
		own.own_station = QStringLiteral("the keys were not agreed, most often another passphrase");
		check(own.summary().contains(QStringLiteral("netcfgd's own station: the keys were not agreed")),
		    "one netcfgd's station holds and could not join says why");
		own.state = QStringLiteral("COMPLETED");
		own.display = QStringLiteral("HomeFiber");
		own.network = QStringLiteral("home");
		own.own_station = QStringLiteral("joined `HomeFiber`, by the access point 02:00:00:00:01:00");
		check(own.summary() == QStringLiteral("wlan0: connected to HomeFiber (home) -- by netcfgd's own station"),
		    "and one it holds says only who holds it");
	}

	/* A captive portal (10.1029): said when it appears, and when signing in
	 * clears it -- news the rung does not carry, being routed throughout. */
	{
		ncfg_connectivity_row clear;
		ncfg_connectivity_row behind;

		clear.rung = ncfg_rung_routed;
		clear.connected = true;
		clear.label = QStringLiteral("Cafe");
		behind = clear;
		behind.portal_interface = QStringLiteral("wlan0");
		behind.portal_url = QStringLiteral("http://example.com/generate_204");
		check(ncfg_tray::notice_for(clear, behind).startsWith(
		          QStringLiteral("Cafe wants you to sign in")),
		      "a captive portal found is said, by the network's name");
		/* The window's words (10.1151), and the menu entry by its own name. */
		check(ncfg_tray::notice_for(clear, behind).startsWith(ncfg_portal_words::wanted(behind)) &&
		          ncfg_tray::notice_for(clear, behind).contains(ncfg_portal_words::sign_in()),
		      "  in the words the window has, naming the entry that opens the page");
		check(ncfg_tray::notice_for(behind, clear).startsWith(QStringLiteral("Signed in: Cafe")),
		      "  and signing in that clears it is said too");
		check(ncfg_tray::notice_for(behind, behind).isEmpty(), "  and a portal still there is not news");
	}

	/* The estate's alarms (10.1028): nothing on the first look; then an
	 * unseen error raised since, once; a warning, a seen one, never. */
	{
		QSet<QString>    known;
		const QByteArray first = "ok 0 1 0 aaaaaaaaaaaaaaaa,netcfgd.config,error,100,0,old";
		const QByteArray later = "ok 0 4 0 aaaaaaaaaaaaaaaa,netcfgd.config,error,100,0,old "
		                         "bbbbbbbbbbbbbbbb,raidcfgd.array,critical,200,0,RAID%206%20degraded "
		                         "cccccccccccccccc,netcfgd.drift,warning,300,0,drift "
		                         "dddddddddddddddd,netcfgd.config,error,400,1,seen";

		check(ncfg_tray::alarm_notices(first, &known, true).isEmpty(),
		      "the first look at the alarms says nothing");
		const QStringList said = ncfg_tray::alarm_notices(later, &known, false);
		check(said == QStringList { QStringLiteral(
		                  "bbbbbbbbbbbbbbbb: critical raidcfgd.array: RAID 6 degraded") },
		      "  then a new unseen critical is said, in its own words, and nothing else");
		check(ncfg_tray::alarm_notices(later, &known, false).isEmpty(), "  and only once");
	}

	return failures ? 1 : 0;
}
