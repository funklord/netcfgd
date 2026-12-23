/*
 * wifi_radio_states.cpp -- the three states a radio can be in, and the one
 * sentence each of them gets.
 *
 * A radio is not activated-or-not. It is netcfgd's, or nobody's, or another
 * manager's -- and the third is the one that wastes an afternoon: netcfgd
 * declines to take a radio while another manager is running it, so a client
 * offering "activate" there sends somebody to press a button that cannot work.
 *
 * What is tested here is `ncfg_radio_row::state()`, which is where the wording
 * lives so that the GUI, the TUI and `ncfg wifi radios` say the same thing
 * about the same condition -- the reason a scan row carries `display` rather
 * than each widget formatting its own. The button wiring that consumes it
 * needs a daemon and belongs in a live test; this is the part that can be
 * checked with neither a daemon nor a radio.
 */

#include "../src/ncfg_connection.h"

#include <QCoreApplication>
#include <QString>

#include <cstdio>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "wifi_radio_states: %-56s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

int main(int argc, char **argv)
{
	QCoreApplication app(argc, argv);

	ncfg_radio_row ours;
	ours.name = QStringLiteral("wlan0");
	ours.activated = true;
	ours.supplicant = true;
	check(ours.state() == QStringLiteral("netcfgd's"), "a working radio says so plainly");

	ncfg_radio_row stalled;
	stalled.activated = true;
	stalled.supplicant = false;
	check(stalled.state().contains(QStringLiteral("no supplicant")),
	      "activated with nothing answering is named as the fault it is");

	ncfg_radio_row theirs;
	theirs.activated = false;
	theirs.supplicant = true;
	check(theirs.state().contains(QStringLiteral("another manager")),
	      "a radio somebody else holds says who has it");
	check(theirs.state().contains(QStringLiteral("stop it")),
	      "and says what to do about it, which is the whole point");

	ncfg_radio_row free_radio;
	free_radio.activated = false;
	free_radio.supplicant = false;
	check(free_radio.state() == QStringLiteral("not activated"),
	      "a free radio is not confused with somebody else's");

	/* The distinction the fourth state must not blur: two radios that are both
	 * "not activated" and need entirely different things done about them. */
	check(theirs.state() != free_radio.state(),
	      "the two unactivated states are not the same sentence");

	/* **Why netcfgd's own station did not join, in its own words** (10.1105).
	 * An 802.1X refusal ends the station `no-keys`, and the daemon says it as
	 * "802.1X did not let it in" with the peer's and the tunnel's reasons --
	 * which a bare DISCONNECTED does not, and which is all an operator has to
	 * tell a wrong password from a server that is not the network's. */
	ncfg_wifi_status_row refused;
	refused.interface = QStringLiteral("wlan0");
	refused.state = QStringLiteral("DISCONNECTED");
	refused.own_station = QStringLiteral(
	    "802.1X did not let it in: 802.1X: the server's certificate is not signed by the CA");
	const QString line = refused.summary();
	check(line.contains(QStringLiteral("802.1X did not let it in")) &&
	          line.contains(QStringLiteral("not signed by the CA")),
	      "an 802.1X refusal is said with its reason");
	check(line.contains(QStringLiteral("netcfgd's own station")),
	      "and as the station's, not the supplicant's");
	ncfg_wifi_status_row joined = refused;
	joined.state = QStringLiteral("COMPLETED");
	joined.display = QStringLiteral("corp");
	joined.own_station = QStringLiteral("joined `corp`, by the access point 02:00:00:00:01:00");
	check(!joined.summary().contains(QStringLiteral("802.1X")),
	      "a join that went through says only who joined it");

	if (failures) {
		fprintf(stderr, "wifi_radio_states: %d failed\n", failures);
		return 1;
	}
	fprintf(stderr, "wifi_radio_states: all checks passed\n");
	return 0;
}
