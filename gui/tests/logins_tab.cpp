/*
 * logins_tab.cpp -- the logins tab against a real daemon and its fuzznet node
 * (project.md 10.954).
 *
 * Every change is made as a person makes it, through the buttons and the
 * dialog, and read back with the client library rather than from the table, so
 * a view that drew what it was told and sent nothing would fail. A login with
 * another consumer's attribute is there from the start: changing its VLAN has
 * to keep that.
 *
 * HOW IT STOPS: one daemon, killed at the end; the wait for its socket is
 * bounded at ten seconds, and each modal is driven by one timer, with a second
 * that closes whatever is still open after five seconds.
 */

#include "../src/logins_view.h"
#include "../src/ncfg_connection.h"
extern "C" {
#include "ncfg_fuzznet.h"
}

#include <QApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <cstdio>
#include <cstdlib>
#include <functional>

static int failures;

static void check(bool passed, const char *what, const QString &got = QString())
{
	fprintf(stderr, "logins_tab: %-60s %s\n", what, passed ? "ok" : "FAILED");
	if (!passed) {
		fprintf(stderr, "            got: %s\n", qPrintable(got));
		failures++;
	}
}

static QByteArray node;

/* The logins fuzznet holds, not the ones on screen. */
static QString kept()
{
	ncfg_login_t *logins = nullptr;
	size_t        count = 0;
	char          why[256] = "";
	QStringList   all;

	if (!ncfg_login_list(node.constData(), &logins, &count, why, sizeof(why))) {
		return QStringLiteral("unread: ") + QString::fromUtf8(why);
	}
	for (size_t at = 0; at < count; at++) {
		all << QStringLiteral("%1[%2]").arg(QString::fromUtf8(logins[at].principal),
		    QString::fromUtf8(logins[at].attributes));
	}
	free(logins);
	return all.join(QLatin1Char(' '));
}

static bool admitted(const char *who, const char *password)
{
	ncfg_login_verdict_t verdict;
	char                 why[256];

	return ncfg_login_decide(node.constData(), who, password, &verdict, why, sizeof(why)) &&
	    verdict.admit;
}

/* Press `button`, whose modal `act` is handed. */
static void with_modal(QWidget *view, const char *button,
    const std::function<void(QWidget *)> &act)
{
	bool met = false;
	QTimer::singleShot(100, view, [&]() {
		if (QWidget *modal = QApplication::activeModalWidget()) {
			met = true;
			act(modal);
		}
	});
	QTimer watchdog;
	watchdog.setSingleShot(true);
	QObject::connect(&watchdog, &QTimer::timeout, view, []() {
		if (QWidget *modal = QApplication::activeModalWidget()) {
			modal->close();
		}
	});
	watchdog.start(5000);
	view->findChild<QPushButton *>(QString::fromLatin1(button))->click();
	check(met, "  a dialog opened", QString::fromLatin1(button));
}

static void fill(QWidget *dialog, const QString &name, int vlan, const QString &password)
{
	if (!name.isEmpty()) {
		dialog->findChild<QLineEdit *>(QStringLiteral("login_name"))->setText(name);
	}
	dialog->findChild<QSpinBox *>(QStringLiteral("login_vlan"))->setValue(vlan);
	dialog->findChild<QLineEdit *>(QStringLiteral("login_password"))->setText(password);
	QMetaObject::invokeMethod(dialog, "submit");
}

static void choose(QWidget *view, const QString &who)
{
	auto *table = view->findChild<QTableWidget *>();
	for (int row = 0; row < table->rowCount(); row++) {
		if (table->item(row, 0)->text() == who) {
			table->selectRow(row);
			return;
		}
	}
	check(false, "the login is on screen", who);
}

int main(int argc, char **argv)
{
	QApplication  app(argc, argv);
	QTemporaryDir work;
	QProcess      daemon;
	const QString run = work.path() + QStringLiteral("/run");
	const QString etc = work.path() + QStringLiteral("/etc");
	const QString wpa = work.path() + QStringLiteral("/wpa");

	QDir().mkpath(run);
	QDir().mkpath(etc);
	QDir().mkpath(wpa);
	QFile conf(etc + QStringLiteral("/netcfgd.conf"));
	if (!conf.open(QIODevice::WriteOnly)) {
		return 1;
	}
	conf.close();
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
	daemon.setProcessEnvironment(environment);
	daemon.start(QStringLiteral(NETCFGD_BINARY), { QStringLiteral("--no-apply-on-start") });
	node = (run + QStringLiteral("/fuzznet.sock")).toUtf8();
	QElapsedTimer waited;
	waited.start();
	while (!QFile::exists(QString::fromUtf8(node)) && waited.elapsed() < 10000) {
		QThread::msleep(50);
	}

	ncfg_connection connection;
	QString         error;
	char            why[256] = "";
	if (!connection.open(run + QStringLiteral("/netcfgd.sock"), &error) ||
	    !ncfg_login_set(node.constData(), "login:bob", "zone=lab vlan=20", why, sizeof(why))) {
		fprintf(stderr, "logins_tab: no daemon to ask: %s %s\n", qPrintable(error), why);
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	{
		ncfg_logins_view view(&connection);
		QString          said;
		QObject::connect(&view, &ncfg_logins_view::reported, &view,
		    [&said](const QString &summary) { said = summary; });
		view.resize(720, 320);
		view.show();
		view.refresh();
		auto *table = view.findChild<QTableWidget *>();
		check(table->rowCount() == 1 && table->item(0, 0)->text() == QStringLiteral("bob") &&
		        table->item(0, 1)->text() == QStringLiteral("20") &&
		        table->item(0, 2)->text() == QStringLiteral("zone=lab"),
		    "the login there is, its VLAN apart from the rest", said);

		with_modal(&view, "login_add",
		    [](QWidget *dialog) { fill(dialog, QStringLiteral("alice"), 10,
		                              QStringLiteral("wonder land")); });
		check(kept() == QStringLiteral("login:alice[vlan=10] login:bob[zone=lab vlan=20]"),
		    "adding one keeps it, with its VLAN", kept());
		check(admitted("login:alice", "wonder land") && !admitted("login:alice", "wonderland"),
		    "  and its password, which lets in nobody else's");
		check(table->rowCount() == 2 && said.contains(QStringLiteral("alice")),
		    "  and the table has it", said);

		with_modal(&view, "login_add", [](QWidget *dialog) {
			fill(dialog, QStringLiteral("bob"), 0, QStringLiteral("x"));
			const QString note =
			    dialog->findChild<QLabel *>(QStringLiteral("login_note"))->text();
			check(note.contains(QStringLiteral("already")),
			    "  one that is there is refused, not written over", note);
			dialog->close();
		});
		check(kept().contains(QStringLiteral("login:bob[zone=lab vlan=20]")),
		    "  and is as it was", kept());

		choose(&view, QStringLiteral("bob"));
		with_modal(&view, "login_change",
		    [](QWidget *dialog) { fill(dialog, QString(), 30, QString()); });
		check(kept().contains(QStringLiteral("login:bob[zone=lab vlan=30]")),
		    "changing a VLAN keeps the attribute beside it", kept());

		choose(&view, QStringLiteral("alice"));
		with_modal(&view, "login_remove", [](QWidget *box) {
			qobject_cast<QMessageBox *>(box)->button(QMessageBox::Cancel)->click();
		});
		check(kept().contains(QStringLiteral("login:alice")), "a removal cancelled removes nothing",
		    kept());
		choose(&view, QStringLiteral("alice"));
		with_modal(&view, "login_remove", [](QWidget *box) {
			qobject_cast<QMessageBox *>(box)->button(QMessageBox::Yes)->click();
		});
		check(kept() == QStringLiteral("login:bob[zone=lab vlan=30]") &&
		        !admitted("login:alice", "wonder land"),
		    "  and one confirmed refuses them from then on", kept());

		daemon.kill();
		daemon.waitForFinished(2000);
		view.refresh();
		check(table->rowCount() == 0 &&
		        !view.findChild<QPushButton *>(QStringLiteral("login_add"))->isEnabled(),
		    "with the daemon gone it says so and offers nothing", said);
	}

	fprintf(stderr, "logins_tab: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
