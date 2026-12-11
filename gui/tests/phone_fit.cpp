/*
 * phone_fit.cpp -- the window and its dialogs fit a phone (project.md 10.990,
 * 10.992).
 *
 * WHY THIS EXISTS
 *   On a hull phone 411 pixels wide the window ran off the right of the
 *   screen at 788, and the first dialog opened at 486: a row of buttons, a
 *   choice as wide as its longest entry, a sentence that would not wrap, a
 *   key with nowhere to break. Each was fixed where it lived, and the next
 *   row of buttons written anywhere would undo it without a word, since no
 *   desktop shows it. So every window this can open with no daemon is
 *   opened under the mobile fit and measured: none, and nothing in one,
 *   wider than 380, which leaves a phone's margins.
 *
 *   A widget wider than its window is reported too, since a tab widget is as
 *   wide as its widest page, shown or not, and a scrolled dialog is narrow
 *   with its contents running past the screen.
 *
 * HOW IT STOPS
 *   Each window is shown, measured and deleted in turn; nothing waits on an
 *   event loop or a daemon, so it ends when the list does.
 */

#include "../src/layout.h"
#include "../src/main_window.h"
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
#include "../src/linkset_dialog.h"
#include "../src/mesh_dialog.h"
#include "../src/network_dialog.h"
#include "../src/probe_dialog.h"
#include "../src/rule_dialog.h"
#include "../src/zone_dialog.h"

#include <QApplication>
#include <QLabel>
#include <QTemporaryDir>

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <utility>
#include <vector>

static int failures;

/* A phone 411 wide, less a margin on each side. */
static const int widest = 380;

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

static int wanted_width(const QWidget *widget)
{
	return qMax(widget->minimumSizeHint().width(), widget->minimumWidth());
}

/* The widest widgets inside, by class and name, for the failure's line. */
static void too_wide(const QWidget *widget, QStringList *found)
{
	for (const QObject *child : widget->children()) {
		const auto *inside = qobject_cast<const QWidget *>(child);

		if (!inside || inside->isWindow()) {
			continue;
		}
		if (wanted_width(inside) > widest) {
			found->append(QStringLiteral("%1 %2 %3")
			                  .arg(QString::fromLatin1(inside->metaObject()->className()),
			                       inside->objectName())
			                  .arg(wanted_width(inside)));
		}
		too_wide(inside, found);
	}
}

static void measure(QWidget *window, const char *what)
{
	QStringList found;

	window->show();
	QApplication::processEvents();
	too_wide(window, &found);
	check(wanted_width(window) <= widest && found.isEmpty(), what,
	      QStringLiteral("%1 wide; %2").arg(wanted_width(window)).arg(found.join(QStringLiteral(", "))));
}

int main(int argc, char **argv)
{
	QTemporaryDir empty;
	setenv("XDG_RUNTIME_DIR", qPrintable(empty.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(empty.path()), 1);
	QApplication app(argc, argv);

	app.installEventFilter(new ncfg_mobile_fit(&app));
	ncfg_connection connection;

	{
		ncfg_main_window window(&connection);

		/* A host's whole key, which is what the line holds on a phone. */
		for (QLabel *label : window.findChildren<QLabel *>()) {
			if (label->text().startsWith(QStringLiteral("netcfgd at"))) {
				label->setText(QStringLiteral(
				    "netcfgd at host e6f854de77e0be58c9b4b2852ef13afc7138e623614c3c99dc7d2a0123456789"));
			}
		}
		measure(&window, "the window, a host's key and every page behind its tabs");
	}

	const std::vector<std::pair<const char *, std::function<QDialog *()>>> dialogs = {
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

		measure(dialog, qPrintable(QStringLiteral("the dialog for %1").arg(QString::fromLatin1(one.first))));
		delete dialog;
	}
	fprintf(stderr, "phone_fit: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
