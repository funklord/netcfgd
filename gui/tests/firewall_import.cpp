/*
 * firewall_import.cpp -- iptables' firewall taken over from the window
 * (project.md 10.1057).
 *
 * The tab and its dialog against a real daemon and the real `iptables-nft`:
 * the button is there where iptables filters and netcfgd does not, the dialog
 * shows the rules converted, switching and putting back do, and kept, a rule
 * changed in the tab leaves the iptables rules out -- a save that dropped
 * `replaces` would bring both into force.
 *
 * **As root in a namespace of its own only**, NCFG_COUNTS_NAMESPACE saying so,
 * as firewall_counts.cpp has it: `unshare -rn`. Anywhere else it skips.
 *
 * HOW IT STOPS: one daemon, killed at the end; every wait is bounded.
 */

#include "../src/firewall_dialog.h"
#include "../src/firewall_import_dialog.h"
#include "../src/firewall_view.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>
#include <functional>
#include <unistd.h>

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

static void check(bool ok, const char *what)
{
	fprintf(stderr, "firewall_import: %-60s %s\n", what, ok ? "ok" : "FAILED");
	failures += ok ? 0 : 1;
}

static QString run(const QString &program, const QStringList &words, const QByteArray &input = {})
{
	QProcess one;

	one.start(program, words);
	one.write(input);
	one.closeWriteChannel();
	one.waitForFinished(10000);
	return QString::fromUtf8(one.readAllStandardOutput());
}

static bool drops()
{
	return run(QStringLiteral("iptables-nft-save"), {}).contains(QLatin1String(":INPUT DROP"));
}

static bool until(const std::function<bool()> &holds, int milliseconds)
{
	QElapsedTimer waited;

	waited.start();
	while (!holds() && waited.elapsed() < milliseconds) {
		QCoreApplication::processEvents();
		QThread::msleep(50);
	}
	return holds();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	qputenv("PATH", qgetenv("PATH") + ":/usr/sbin:/sbin");
	QApplication app(argc, argv);

	if (geteuid() != 0 || !qEnvironmentVariableIsSet("NCFG_COUNTS_NAMESPACE")) {
		fprintf(stderr, "firewall_import: skipping: run it under `unshare -rn` with "
		                "NCFG_COUNTS_NAMESPACE set\n");
		return 0;
	}
	QTemporaryDir work;
	const QString etc = work.path() + QStringLiteral("/etc");
	const QString state = work.path() + QStringLiteral("/run");

	QDir().mkpath(etc + QStringLiteral("/conf.d"));
	QDir().mkpath(state);
	QDir().mkpath(work.path() + QStringLiteral("/home"));
	QFile conf(etc + QStringLiteral("/netcfgd.conf"));
	if (!conf.open(QIODevice::WriteOnly)) {
		return 1;
	}
	conf.write("global { control { root = \"any\" } }\ndevice \"d0\" { kind = \"dummy\" }\n"
	           "interface \"d0\" { config = [\"10.9.9.1/24\"] }\n");
	conf.close();
	(void)run(QStringLiteral("iptables-nft-restore"), {},
	    "*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n"
	    "-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n"
	    "*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n"
	    "-A PREROUTING -i d0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.9.9.7:80\nCOMMIT\n");
	check(drops(), "iptables filters here");

	QProcess            daemon;
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), state);
	environment.insert(QStringLiteral("HOME"), work.path() + QStringLiteral("/home"));
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), work.path());
	environment.insert(QStringLiteral("NCFG_RESOLV_CONF"), work.path() + QStringLiteral("/resolv"));
	daemon.setProcessEnvironment(environment);
	daemon.start(QStringLiteral(NETCFGD_BINARY), {});

	ncfg_connection connection;
	QString         error;
	if (!until([&]() { return QFile::exists(state + QStringLiteral("/state/standing.json")); }, 15000) ||
	    !connection.open(state + QStringLiteral("/netcfgd.sock"), &error)) {
		fprintf(stderr, "firewall_import: the daemon did not answer: %s\n%s\n", qPrintable(error),
		    daemon.readAllStandardError().constData());
		daemon.kill();
		daemon.waitForFinished();
		return 1;
	}
	{
		ncfg_firewall_view view(&connection);
		view.refresh();
		settle(view);
		auto *button = view.findChild<QPushButton *>(QStringLiteral("firewall_import"));
		check(button && !button->isHidden(), "the tab offers to take it over");

		ncfg_firewall_import_dialog dialog(&connection);
		check(dialog.load(), "the dialog has something to show");
		check(dialog.findChild<QPlainTextEdit *>(QStringLiteral("import_text"))
		          ->toPlainText().contains(QLatin1String("replaces = [\"iptables:filter/INPUT\"]")),
		    "  which is the rules as netcfgd's");
		auto *over = dialog.findChild<QPushButton *>(QStringLiteral("import_switch"));
		check(over->isEnabled(), "  and nothing is left out, so it may be switched to");
		over->click();
		check(until([]() { return !drops(); }, 15000), "switched, iptables' rules are out");
		dialog.findChild<QPushButton *>(QStringLiteral("import_back"))->click();
		check(until(drops, 15000), "put back, they are in");

		ncfg_firewall_import_dialog again(&connection);
		check(until([&]() { return again.load(); }, 5000), "it can be done again");
		again.findChild<QPushButton *>(QStringLiteral("import_switch"))->click();
		check(until([]() { return !drops(); }, 15000), "  and switched");
		again.findChild<QPushButton *>(QStringLiteral("import_keep"))->click();
		check(again.findChild<QLabel *>(QStringLiteral("import_said"))->text()
		          .contains(QLatin1String("Kept")), "  and kept");

		check(until([&]() { return again.findChild<QPlainTextEdit *>(QStringLiteral("import_text"))
		          ->toPlainText().contains(QLatin1String("translation \"d0\"")); }, 100),
		    "what iptables translates is offered next");
		again.findChild<QPushButton *>(QStringLiteral("import_switch"))->click();
		check(until([]() { return !run(QStringLiteral("iptables-nft-save"), {})
		          .contains(QLatin1String("DNAT")); }, 15000), "  and switched, iptables does not");
		again.findChild<QPushButton *>(QStringLiteral("import_keep"))->click();

		view.refresh();
		settle(view);
		check(button->isHidden(), "there is nothing more to take over");
		ncfg_firewall_settings settings;
		check(connection.firewall(&settings, &error) && settings.replaces.size() == 2,
		    "the window knows what the firewall replaced");
		settings.input.rules.removeLast();
		check(ncfg_firewall_write(&connection, settings, &error), "a rule is taken away in the tab");
		(void)until([&]() {
			ncfg_firewall_settings now;
			return connection.firewall(&now, &error) && now.input.rules.size() == settings.input.rules.size();
		}, 10000);
		QThread::sleep(2);
		check(connection.firewall(&settings, &error) && settings.replaces.size() == 2 && !drops(),
		    "  and iptables' rules stay out");
		QFile written(etc + QStringLiteral("/conf.d/firewall.conf"));
		check(written.open(QIODevice::ReadOnly) && !written.readAll().contains("iptables:nat/"),
		    "  what the translation replaced is said in its own file alone");
	}
	connection.close();
	daemon.terminate();
	if (!daemon.waitForFinished(5000)) {
		daemon.kill();
		daemon.waitForFinished();
	}
	fprintf(stderr, failures ? "firewall_import: %d check(s) FAILED\n"
	                         : "firewall_import: all checks passed\n", failures);
	return failures ? 1 : 0;
}
