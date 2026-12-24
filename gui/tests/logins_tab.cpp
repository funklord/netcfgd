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
#include <QCryptographicHash>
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

static QStringList devices()
{
	ncfg_login_certificate_t *found = nullptr;
	size_t                    count = 0;
	char                      why[256] = "";
	QStringList               all;

	if (!ncfg_login_certificate_list(node.constData(), &found, &count, why, sizeof(why))) {
		return QStringList(QStringLiteral("unread: ") + QString::fromUtf8(why));
	}
	for (size_t at = 0; at < count; at++) {
		all << QStringLiteral("%1 %2 %3").arg(QString::fromUtf8(found[at].principal),
		    QString::fromUtf8(found[at].label), QString::fromUtf8(found[at].print));
	}
	free(found);
	return all;
}

static bool admitted_by(const QString &print)
{
	ncfg_login_verdict_t verdict;
	char                 why[256];

	return ncfg_login_decide_certificate(node.constData(), print.toUtf8().constData(), &verdict,
	           why, sizeof(why)) && verdict.admit;
}

static void write(const QString &path, const QByteArray &bytes)
{
	QFile file(path);

	check(file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size(), "  a file", path);
}

static QString print_of(const QByteArray &der)
{
	return QString::fromLatin1(QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex());
}

static void add_device(QWidget *dialog, const QString &file, const QString &label)
{
	dialog->findChild<QLineEdit *>(QStringLiteral("device_file"))->setText(file);
	dialog->findChild<QLineEdit *>(QStringLiteral("device_label"))->setText(label);
	dialog->findChild<QPushButton *>(QStringLiteral("device_add"))->click();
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
	if (auto *logins = qobject_cast<ncfg_logins_view *>(view)) {
		settle(*logins);
	}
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
		settle(view);
		auto *table = view.findChild<QTableWidget *>();
		check(table->rowCount() == 1 && table->item(0, 0)->text() == QStringLiteral("bob") &&
		        table->item(0, 1)->text() == QStringLiteral("20") &&
		        table->item(0, 3)->text() == QStringLiteral("zone=lab"),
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

		/* What these hold does not matter to fuzznet, which reads no X.509. */
		const QByteArray phone("the phone, der");
		QByteArray       laptop("\x30\x82\x00\x00\x30", 5);
		laptop += QByteArray(300, 'l');
		laptop[2] = static_cast<char>((laptop.size() - 4) >> 8);
		laptop[3] = static_cast<char>((laptop.size() - 4) & 0xff);
		const QString pem = work.path() + QStringLiteral("/phone.pem");
		const QString der = work.path() + QStringLiteral("/laptop.cer");
		const QString key = work.path() + QStringLiteral("/key.pem");
		write(pem, "-----BEGIN CERTIFICATE-----\n" + phone.toBase64() +
		        "\n-----END CERTIFICATE-----\n");
		write(der, laptop);
		write(key, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
		const QString phone_print = print_of(phone);
		const QString laptop_print = print_of(laptop);

		choose(&view, QStringLiteral("alice"));
		with_modal(&view, "login_devices", [&](QWidget *dialog) {
			add_device(dialog, key, QStringLiteral("phone"));
			const QString note =
			    dialog->findChild<QLabel *>(QStringLiteral("devices_note"))->text();
			check(devices().isEmpty() && note.contains(QStringLiteral("no certificate")),
			    "a file with no certificate in it is refused, saying so", note);
			add_device(dialog, pem, QStringLiteral("phone"));
			add_device(dialog, der, QString());
			dialog->close();
		});
		check(devices().contains(QStringLiteral("login:alice phone ") + phone_print) &&
		        devices().contains(QStringLiteral("login:alice  ") + laptop_print),
		    "a device is added from PEM and from DER, by its SHA-256",
		    devices().join(QLatin1Char('|')));
		check(admitted_by(phone_print) && admitted_by(laptop_print), "  and logs in by it");
		check(table->item(0, 2)->text() == QStringLiteral("2") && table->item(1, 2)->text().isEmpty(),
		    "  and the table counts them, beside whose they are", table->item(0, 2)->text());

		choose(&view, QStringLiteral("bob"));
		with_modal(&view, "login_devices", [](QWidget *dialog) {
			check(dialog->findChild<QTableWidget *>()->rowCount() == 0,
			    "  and they are not offered as somebody else's");
			dialog->close();
		});

		choose(&view, QStringLiteral("alice"));
		with_modal(&view, "login_devices", [&](QWidget *dialog) {
			auto *list = dialog->findChild<QTableWidget *>();
			for (int row = 0; row < list->rowCount(); row++) {
				if (list->item(row, 0)->text() == QStringLiteral("phone")) {
					list->selectRow(row);
				}
			}
			with_modal(dialog, "device_remove", [](QWidget *box) {
				qobject_cast<QMessageBox *>(box)->button(QMessageBox::Yes)->click();
			});
			dialog->close();
		});
		check(!admitted_by(phone_print) && admitted_by(laptop_print) &&
		        admitted("login:alice", "wonder land"),
		    "a lost device is removed alone", devices().join(QLatin1Char('|')));

		with_modal(&view, "login_add",
		    [](QWidget *dialog) { fill(dialog, QStringLiteral("carol"), 0, QString()); });
		check(kept().contains(QStringLiteral("login:carol[]")) &&
		        said.contains(QStringLiteral("once a device")),
		    "somebody may be added with no password, for a certificate", said);
		choose(&view, QStringLiteral("carol"));
		with_modal(&view, "login_remove", [](QWidget *box) {
			qobject_cast<QMessageBox *>(box)->button(QMessageBox::Yes)->click();
		});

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
		settle(view);
		check(table->rowCount() == 0 &&
		        !view.findChild<QPushButton *>(QStringLiteral("login_add"))->isEnabled(),
		    "with the daemon gone it says so and offers nothing", said);
	}

	fprintf(stderr, "logins_tab: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
