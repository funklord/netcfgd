/*
 * access_policy.cpp -- an editor has to load the value it edits.
 *
 * The access tab has three combo boxes, one per control tier, and `apply()`
 * sends all three. They were filled once in the constructor and left at index
 * 0 -- `root only` -- and nothing ever read the machine's policy into them. So
 * an operator who opened the tab to change `admin` (now `root`) alone sent
 * `set root root <their choice>` and reset the other two.
 *
 * Measured before the fix, on a machine whose policy was
 * `observe = any, wifi = any, admin = root`: changing only `admin` left every
 * non-root client locked out, this window included, with the note reporting
 * success. Recovery needed `sudo ncfg control set` from a terminal.
 *
 * So the property is not "the combos have items". It is that after a refresh
 * each combo carries what the daemon says is in force -- which is what makes
 * an Apply aimed at one tier leave the other two where they were.
 *
 * A real daemon, because the policy has to come from somewhere and the point
 * of the test is the socket round trip the old code did not make.
 */

#include "../src/access_view.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QTableWidget>
#include <QList>
#include <QProcess>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

/* A pane reads off the window's thread (10.1110): wait, bounded, for its read
 * and the one a write sets off to be drawn. */
template <typename view_t>
static void settle(const view_t &view)
{
	QElapsedTimer waited;

	waited.start();
	while (view.reading() && waited.elapsed() < 8000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
}

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "access_policy: %-46s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "                 expected: %s\n", qPrintable(want));
		fprintf(stderr, "                 actual:   %s\n", qPrintable(got));
		failures++;
	}
}

/* The data behind whatever a combo is showing, which is what `apply()` sends. */
static QString shown(const QWidget *view, const char *name)
{
	const auto boxes = view->findChildren<QComboBox *>(QString::fromLatin1(name));
	if (boxes.isEmpty()) {
		return QStringLiteral("<no such combo>");
	}
	return boxes.first()->currentData().toString();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	/* Skipped loudly, the way `make gui` skips itself without qmake: this
	 * probe drives a real daemon, and the gui target does not build the Rust
	 * side. A machine that has not built it should say so rather than report a
	 * failure that is about the build. */
	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "access_policy: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	QTemporaryDir work;
	if (!work.isValid()) {
		fprintf(stderr, "access_policy: no temporary directory\n");
		return 1;
	}
	const QString etc = work.filePath(QStringLiteral("etc"));
	const QString run = work.filePath(QStringLiteral("run"));
	const QString wpa = work.filePath(QStringLiteral("wpa"));
	QDir().mkpath(etc);
	QDir().mkpath(run);
	QDir().mkpath(wpa);

	/* A policy that is not the combos' default in any of the three, so a view
	 * that failed to load would show `root` for all of them and be caught. */
	QFile conf(etc + QStringLiteral("/netcfgd.conf"));
	if (!conf.open(QIODevice::WriteOnly)) {
		fprintf(stderr, "access_policy: cannot write the configuration\n");
		return 1;
	}
	/* And two users' grants (0347), named for accounts this machine need not
	 * have, so neither decides what this test's own connection may do. */
	conf.write("global {\n\tcontrol {\n\t\tview   = \"any\"\n"
	           "\t\tlaptop = \"group:netcfgd\"\n\t\troot   = \"any\"\n"
	           "\t\tuser ncfg-test-alice { tier = \"view\"; estate = true }\n"
	           "\t\tuser ncfg-test-bob { tier = \"none\" }\n\t}\n}\n");
	conf.close();

	QProcess daemon;
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	// **And the control directory, which is a third path (0224).** Setting the
	// config and run directories reads as complete isolation and is not:
	// wpa_supplicant's control directory defaults to the host's
	// /run/wpa_supplicant, so a daemon started here swept the running machine's
	// reply sockets on startup and left two of its own behind on the way out.
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
	daemon.setProcessEnvironment(environment);
	daemon.start(QStringLiteral(NETCFGD_BINARY), { QStringLiteral("--no-apply-on-start") });

	const QString socket = run + QStringLiteral("/netcfgd.sock");
	const QString listening = run + QStringLiteral("/fuzznet.sock");
	QElapsedTimer waited;
	waited.start();
	while (!QFile::exists(listening) && waited.elapsed() < 10000) {
		app.processEvents();
		QThread::msleep(50);
	}
	if (!QFile::exists(listening)) {
		fprintf(stderr, "access_policy: the daemon never bound its socket\n");
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	ncfg_connection connection;
	QString error;
	if (!connection.open(socket, &error)) {
		fprintf(stderr, "access_policy: cannot reach the daemon: %s\n", qPrintable(error));
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	ncfg_access_view view(&connection);
	view.resize(480, 360);
	view.show();
	view.refresh();
	settle(view);

	check(shown(&view, "access_view"), QStringLiteral("any"),
	      "view shows what the machine has");
	check(shown(&view, "access_laptop"), QStringLiteral("group:netcfgd"),
	      "laptop shows what the machine has");
	check(shown(&view, "access_root"), QStringLiteral("any"),
	      "root shows what the machine has");

	/* The grants table: a row per user, the tier in its drop-down and the
	 * estate in its check box -- choosers, not text. */
	const auto tables = view.findChildren<QTableWidget *>(QStringLiteral("access_users"));
	QTableWidget *table = tables.size() == 1 ? tables.first() : nullptr;
	check(table ? QString::number(table->rowCount()) : QStringLiteral("no table"),
	      QStringLiteral("2"), "each user's grant has a row");
	if (table && table->rowCount() == 2) {
		const auto *tier = qobject_cast<QComboBox *>(table->cellWidget(0, 1));
		const auto *other = qobject_cast<QComboBox *>(table->cellWidget(1, 1));
		check(table->item(0, 0)->text(), QStringLiteral("ncfg-test-alice"), "the first user");
		check(tier ? tier->currentText() : QString(), QStringLiteral("view"),
		      "her tier is chosen from a drop-down");
		check(table->item(0, 2)->checkState() == Qt::Checked ? QStringLiteral("estate")
		                                                      : QStringLiteral("local"),
		      QStringLiteral("estate"), "and her estate is a check box, ticked");
		check(other ? other->currentText() : QString(), QStringLiteral("none"),
		      "the second user's tier is none");
		check(table->item(1, 2)->checkState() == Qt::Checked ? QStringLiteral("estate")
		                                                     : QStringLiteral("local"),
		      QStringLiteral("local"), "and his estate is not ticked");
	}

	daemon.kill();
	daemon.waitForFinished(2000);

	fprintf(stderr, "access_policy: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
