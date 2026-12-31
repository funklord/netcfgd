/*
 * dialog_on_screen.cpp -- every dialog, frame and all, fits the screen it opens
 * on, with its Save or OK button inside it.
 *
 * WHY THIS EXISTS
 *   qtkit_form_area (10.1111) asks for all of a form, up to nine tenths of the
 *   screen, and the network, interface, access-point and device dialogs were
 *   resized to their sizeHint() -- which is the form area's nine tenths plus
 *   the note and the row of buttons under it. On the home rig's 1280x900
 *   screen the interface dialog came out as tall as the screen, so with a
 *   window manager's title bar its buttons were below the bottom edge: Save
 *   could not be pressed, and from_one.sh's four window checks failed (the
 *   address typed, never saved). Nothing else saw it, since a test that
 *   calls submit() does not need the button to be on the screen.
 *
 *   So each dialog is opened on a screen of the rig's size and measured: no
 *   taller than nine tenths of it, which leaves a tenth for a frame and a
 *   panel, and its accepting button wholly inside it.
 *
 *   netcfgd held the five to the screen by a helper of its own until qtkit
 *   8d2bed8, whose form area counts what stands over and under it, and which
 *   opens a window within its screen (10.1125). The helper is gone, and this
 *   is what says that qtkit's does the work: the program's every mend is on,
 *   by qtkit_start() as main() has it.
 *
 * HOW IT STOPS
 *   Each dialog is shown, measured and deleted in turn; nothing waits on an
 *   event loop or a daemon, so it ends when the list does.
 */

#include "../src/ncfg_connection.h"
#include "../src/access_point_dialog.h"
#include "../src/add_network_dialog.h"
#include "../src/apply_dialog.h"
#include "../src/block_list_dialog.h"
#include "../src/bluetooth_dialog.h"
#include "../src/device_dialog.h"
#include "../src/dns_record_dialog.h"
#include "../src/explain_dialog.h"
#include "../src/firewall_dialog.h"
#include "../src/hook_dialog.h"
#include "../src/host_list_dialog.h"
#include "../src/interface_dialog.h"
#include "../src/lease_dialog.h"
#include "../src/share_dialog.h"
#include "../src/tunnel_device_dialog.h"
#include "../src/linkset_dialog.h"
#include "../src/mesh_dialog.h"
#include "../src/network_dialog.h"
#include "../src/probe_dialog.h"
#include "../src/rule_dialog.h"
#include "../src/switch_dialog.h"
#include "../src/unifi_dialog.h"
#include "../src/zone_dialog.h"

#include <qtkit/qtkit_start.h>

#include <QApplication>
#include <QDialogButtonBox>
#include <QFile>
#include <QPushButton>
#include <QScreen>
#include <QTemporaryDir>

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <utility>
#include <vector>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "%-68s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

/* The button that accepts: Save, OK, Apply -- the first with that role. */
static QPushButton *accepting(const QDialog *dialog)
{
	for (const QDialogButtonBox *box : dialog->findChildren<QDialogButtonBox *>()) {
		for (QAbstractButton *button : box->buttons()) {
			const QDialogButtonBox::ButtonRole role = box->buttonRole(button);

			if (role == QDialogButtonBox::AcceptRole || role == QDialogButtonBox::ApplyRole ||
			    role == QDialogButtonBox::YesRole) {
				return qobject_cast<QPushButton *>(button);
			}
		}
	}
	return nullptr;
}

static void measure(QDialog *dialog, const QString &what)
{
	dialog->show();
	QApplication::processEvents();
	const QRect room = dialog->screen()->availableGeometry();
	const int tallest = room.height() * 9 / 10;
	const QString label = QStringLiteral("the dialog for %1").arg(what);
	const QString one = label + QStringLiteral(", within the screen");
	check(dialog->height() <= tallest && dialog->width() <= room.width(), qPrintable(one),
	    QStringLiteral("%1x%2 on a %3x%4 screen, %5 at the most")
	        .arg(dialog->width())
	        .arg(dialog->height())
	        .arg(room.width())
	        .arg(room.height())
	        .arg(tallest));
	if (QPushButton *button = accepting(dialog)) {
		const QRect at(button->mapTo(dialog, QPoint(0, 0)), button->size());
		const QString two = label + QStringLiteral(", its \"") + button->text().remove(QLatin1Char('&')) +
		    QStringLiteral("\" inside it");
		check(button->isVisible() && dialog->rect().contains(at), qPrintable(two),
		    QStringLiteral("the button at %1,%2 %3x%4 in a %5x%6 dialog")
		        .arg(at.x())
		        .arg(at.y())
		        .arg(at.width())
		        .arg(at.height())
		        .arg(dialog->width())
		        .arg(dialog->height()));
	}
}

int main(int argc, char **argv)
{
	QTemporaryDir empty;
	setenv("XDG_RUNTIME_DIR", qPrintable(empty.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(empty.path()), 1);
	/* The home rig's screen, 1280x900 (tests/hull/home/from_one.sh), as
	 * Qt's offscreen platform takes one; its default is 800x600. */
	const QString screens = empty.path() + QStringLiteral("/screens.json");
	{
		QFile file(screens);
		if (!file.open(QIODevice::WriteOnly)) {
			fprintf(stderr, "dialog_on_screen: cannot write %s\n", qPrintable(screens));
			return 1;
		}
		file.write("{ \"screens\": [ { \"name\": \"rig\", \"x\": 0, \"y\": 0, \"width\": 1280, "
		           "\"height\": 900, \"logicalDpi\": 96, \"logicalBaseDpi\": 96, \"dpr\": 1 } ] }\n");
	}
	qputenv("QT_QPA_PLATFORM", QByteArray("offscreen:configfile=") + screens.toLocal8Bit());
	QApplication app(argc, argv);
	qtkit_start(app);
	const QRect room = QGuiApplication::primaryScreen()->availableGeometry();
	check(room.size() == QSize(1280, 900), "the screen is the rig's, 1280x900",
	    QStringLiteral("%1x%2").arg(room.width()).arg(room.height()));

	ncfg_connection connection;
	/* A 24-port switch read, the longest form a switch gives (10.1123). */
	ncfg_managed_switch_row big_switch;
	big_switch.name = QStringLiteral("core");
	big_switch.address = QStringLiteral("10.0.0.2");
	big_switch.observed = big_switch.reachable = true;
	for (int port = 1; port <= 24; port++) {
		ncfg_switch_port_seen_row seen;
		seen.name = QString::number(port);
		big_switch.seen_ports << seen;
	}
	big_switch.vlans << QStringLiteral("1: 1 2 3 24") << QStringLiteral("10: 4 5 24t");
	ncfg_network_device leased;
	leased.interface = QStringLiteral("lan0");
	leased.address = QStringLiteral("10.0.0.120");
	leased.mac = QStringLiteral("da:11:22:33:44:55");
	leased.leased = leased.block.blocked = leased.off_wifi = true;
	leased.block.hours = QStringLiteral("21:00-07:00");
	leased.access_point = QStringLiteral("home");
	ncfg_unifi_row controller;
	controller.name = QStringLiteral("office");
	for (int at = 0; at < 6; at++) {
		ncfg_unifi_access_point_row point;
		point.name = QStringLiteral("network %1").arg(at);
		point.security = QStringLiteral("open");
		controller.access_points << point;
	}
	const std::vector<std::pair<const char *, std::function<QDialog *()>>> dialogs = {
		{ "a managed switch", [&]() { return new ncfg_switch_dialog(&connection, big_switch, {}); } },
		{ "a new managed switch", [&]() { return new ncfg_switch_dialog(&connection, {}, {}); } },
		{ "a UniFi controller", [&]() { return new ncfg_unifi_dialog(&connection, controller, {}); } },
		{ "a UniFi WiFi network", [&]() {
				return new ncfg_unifi_access_point_dialog({}, { QStringLiteral("staff") }, {});
			} },
		{ "an access point", [&]() { return new ncfg_access_point_dialog(&connection, {}); } },
		{ "a network found", [&]() {
				return new ncfg_add_network_dialog(&connection, QStringLiteral("6e6574"),
				                                   QStringLiteral("net"), true, true);
			} },
		{ "apply", [&]() { return new ncfg_apply_dialog(&connection); } },
		{ "a block list", [&]() { return new ncfg_block_list_dialog(&connection, {}); } },
		{ "a bluetooth device", [&]() { return new ncfg_bluetooth_dialog(&connection, {}); } },
		{ "a device", [&]() { return new ncfg_device_dialog(&connection, QStringLiteral("eth0")); } },
		{ "a dns record", [&]() { return new ncfg_dns_record_dialog(&connection, {}); } },
		{ "why", [&]() { return new ncfg_explain_dialog(&connection, QStringLiteral("eth0")); } },
		{ "a firewall rule", [&]() {
				return new ncfg_firewall_rule_dialog(&connection, {}, QStringLiteral("input"), -1);
			} },
		{ "a device on the network", [&]() { return new ncfg_lease_dialog(&connection, leased); } },
		{ "the internet shared", [&]() { return new ncfg_share_dialog(&connection); } },
		{ "a device let onto a tunnel", [&]() {
				return new ncfg_tunnel_device_dialog(&connection, QStringLiteral("wg0"));
			} },
		{ "a hook", [&]() { return new ncfg_hook_dialog({}); } },
		{ "a host list", [&]() { return new ncfg_host_list_dialog(&connection, {}); } },
		{ "an interface", [&]() {
				return new ncfg_interface_dialog(&connection, QStringLiteral("eth0"));
			} },
		{ "a group of links", [&]() { return new ncfg_linkset_dialog(&connection, QString()); } },
		{ "a mesh", [&]() { return new ncfg_mesh_dialog(&connection, {}); } },
		{ "a saved network", [&]() { return new ncfg_network_dialog(&connection, {}); } },
		{ "a probe", [&]() { return new ncfg_probe_dialog(&connection, {}); } },
		{ "a routing rule", [&]() { return new ncfg_rule_dialog(&connection, {}); } },
		{ "a zone", [&]() { return new ncfg_zone_dialog(&connection, {}); } },
	};
	for (const auto &one : dialogs) {
		QDialog *dialog = one.second();

		measure(dialog, QString::fromLatin1(one.first));
		delete dialog;
	}
	fprintf(stderr, "dialog_on_screen: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
