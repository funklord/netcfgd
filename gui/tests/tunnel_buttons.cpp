/*
 * tunnel_buttons.cpp -- the devices view brings an IPsec tunnel up and down.
 *
 * `ncfg tunnel up|down` (10.864) asks the daemon to have strongSwan initiate
 * or terminate what a tunnel's `xfrm` block names, and nothing in the window
 * could ask it. The devices view now has two buttons for it, enabled on an
 * `xfrm` row and on nothing else.
 *
 * A real daemon, as device_load starts one, with `NCFG_SWANCTL` naming a
 * script that records what it was asked -- as tests/live/ipsec_report.sh
 * does -- so what is checked is the whole path: the button, the client, the
 * socket, the daemon's judgement against the document, and the command it
 * starts. The daemon starts swanctl detached, so the record is waited for.
 *
 * And an OpenVPN file taken in and taken out again (10.1157): its login asked
 * for, what it lacks said, and nothing of it left behind.
 *
 * HOW IT STOPS: one daemon, killed at the end; the wait for its socket is
 * bounded at ten seconds and each wait for the record at five.
 */

#include "../src/device_dialog.h"
#include "../src/devices_view.h"
#include "../src/vpn_sign_in.h"
#include "../src/ncfg_connection.h"

#include <QComboBox>
#include <QAction>
#include <QApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QDialog>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <cstdio>

static int failures;

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "tunnel_buttons: %-56s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "                 expected: %s\n", qPrintable(want));
		fprintf(stderr, "                 actual:   %s\n", qPrintable(got));
		failures++;
	}
}

static bool write_file(const QString &path, const QString &text)
{
	QFile file(path);
	if (!file.open(QIODevice::WriteOnly)) {
		return false;
	}
	file.write(text.toUtf8());
	return true;
}

/* The lines swanctl was run with that contain `want`, once one does or five
 * seconds have passed. */
static QString asked(const QString &log, const QString &want)
{
	QElapsedTimer waited;
	waited.start();
	for (;;) {
		QFile file(log);
		if (file.open(QIODevice::ReadOnly)) {
			const QString text = QString::fromUtf8(file.readAll()).trimmed();
			if (text.contains(want) || waited.elapsed() > 5000) {
				return text;
			}
		} else if (waited.elapsed() > 5000) {
			return QStringLiteral("<swanctl was not run>");
		}
		QThread::msleep(50);
	}
}

/* Select the row named `name`, as a click would. */
static bool select(QTableWidget *table, const QString &name)
{
	for (int row = 0; row < table->rowCount(); row++) {
		if (table->item(row, 0) && table->item(row, 0)->text() == name) {
			table->selectRow(row);
			return true;
		}
	}
	return false;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "tunnel_buttons: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	QTemporaryDir work;
	const QString etc = work.path() + QStringLiteral("/etc");
	const QString run = work.path() + QStringLiteral("/run");
	const QString wpa = work.path() + QStringLiteral("/wpa");
	const QString log = work.path() + QStringLiteral("/swanctl.log");
	const QString swanctl = work.path() + QStringLiteral("/swanctl");
	QDir().mkpath(etc);
	QDir().mkpath(run);
	QDir().mkpath(wpa);
	if (!write_file(etc + QStringLiteral("/netcfgd.conf"),
	        QStringLiteral("global { control { laptop = \"any\"; root = \"any\" } }\n"
	                       "device ipsec0 {\n\txfrm { if_id = 7; connection = \"home\"; "
	                       "child = \"all\" }\n}\n"
	                       "device dum0 { kind = \"dummy\" }\n"
	                       "device wg9 {\n\twireguard { private_key = \"@secret:wg9\" }\n}\n")) ||
	    !write_file(swanctl, QStringLiteral("#!/bin/sh\necho \"$*\" >> '%1'\n").arg(log)) ||
	    !QFile::setPermissions(swanctl, QFileDevice::ReadOwner | QFileDevice::WriteOwner |
	                                        QFileDevice::ExeOwner)) {
		fprintf(stderr, "tunnel_buttons: could not write the fixture\n");
		return 1;
	}

	QProcess daemon;
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	// The control directory too, or the daemon sweeps the host's (0224).
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
	environment.insert(QStringLiteral("NCFG_SWANCTL"), swanctl);
	environment.insert(QStringLiteral("NCFG_OPENCONNECT"), QStringLiteral("/nonexistent/openconnect"));
	daemon.setProcessEnvironment(environment);
	daemon.start(QStringLiteral(NETCFGD_BINARY), { QStringLiteral("--no-apply-on-start") });

	const QString listening = run + QStringLiteral("/fuzznet.sock");
	QElapsedTimer waited;
	waited.start();
	while (!QFile::exists(listening) && waited.elapsed() < 10000) {
		QThread::msleep(50);
	}
	if (!QFile::exists(listening)) {
		fprintf(stderr, "tunnel_buttons: the daemon did not come up\n");
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	ncfg_connection connection;
	QString error;
	if (!connection.open(run + QStringLiteral("/netcfgd.sock"), &error)) {
		fprintf(stderr, "tunnel_buttons: could not connect: %s\n", qPrintable(error));
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	ncfg_devices_view view(&connection);
	QString said;
	QObject::connect(&view, &ncfg_devices_view::reported,
	    [&said](const QString &summary) { said = summary; });
	view.refresh();
	/* Read off the window's thread (10.1110): waited for, the loop turning. */
	{
		QElapsedTimer waited;

		waited.start();
		while (view.reading() && waited.elapsed() < 10000) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		}
	}
	auto *table = view.findChild<QTableWidget *>();
	auto *up = view.findChild<QPushButton *>(QStringLiteral("tunnel_up"));
	auto *down = view.findChild<QPushButton *>(QStringLiteral("tunnel_down"));
	if (!table || !up || !down) {
		fprintf(stderr, "tunnel_buttons: the view has no table or no tunnel buttons\n");
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	check(QString::fromLatin1(up->isEnabled() ? "enabled" : "disabled"),
	    QStringLiteral("disabled"), "with nothing selected, there is no tunnel to bring up");

	check(QString::fromLatin1(select(table, QStringLiteral("dum0")) ? "selected" : "absent"),
	    QStringLiteral("selected"), "a device that is not a tunnel is listed");
	check(QString::fromLatin1(up->isEnabled() || down->isEnabled() ? "enabled" : "disabled"),
	    QStringLiteral("disabled"), "  and offers neither button");

	/* A WireGuard tunnel is switched rather than asked of strongSwan (0329),
	 * and offers the same two buttons. */
	check(QString::fromLatin1(select(table, QStringLiteral("wg9")) ? "selected" : "absent"),
	    QStringLiteral("selected"), "a WireGuard tunnel is listed");
	check(QString::fromLatin1(up->isEnabled() && down->isEnabled() ? "enabled" : "disabled"),
	    QStringLiteral("enabled"), "  and offers both");

	check(QString::fromLatin1(select(table, QStringLiteral("ipsec0")) ? "selected" : "absent"),
	    QStringLiteral("selected"), "the tunnel is listed");
	check(QString::fromLatin1(up->isEnabled() && down->isEnabled() ? "enabled" : "disabled"),
	    QStringLiteral("enabled"), "  and offers both");

	up->click();
	check(said, QStringLiteral("asked strongSwan to bring ipsec0 up"),
	    "bring up says what it asked");
	check(asked(log, QStringLiteral("--initiate")),
	    QStringLiteral("--initiate --child all --ike home"),
	    "  and strongSwan is asked for the child of the connection");

	down->click();
	check(said, QStringLiteral("asked strongSwan to take ipsec0 down"),
	    "take down says what it asked");
	check(asked(log, QStringLiteral("--terminate")).section(QLatin1Char('\n'), -1),
	    QStringLiteral("--terminate --ike home"), "  and strongSwan is asked to end it");

	const auto reread = [&view]() {
		QElapsedTimer waited;
		view.refresh();
		waited.start();
		while (view.reading() && waited.elapsed() < 10000) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		}
	};
	/* Answer the next dialogs in turn: a word for one with a field, Yes for
	 * one with none. Each is looked for ten seconds at most. */
	QStringList answers;
	QTimer      answering;
	int         looks = 0;
	QObject::connect(&answering, &QTimer::timeout, [&answers, &answering, &looks]() {
		auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
		if (answers.isEmpty() || ++looks > 1000) {
			answering.stop();
		} else if (dialog && dialog->isVisible()) {
			if (auto *field = dialog->findChild<QLineEdit *>()) {
				field->setText(answers.takeFirst());
				dialog->accept();
			} else {
				answers.takeFirst();
				dialog->done(QMessageBox::Yes);
			}
		}
	});
	const QString vpn = work.path() + QStringLiteral("/office.ovpn");
	const QString stored = etc + QStringLiteral("/secrets/office");
	const QString text = QStringLiteral("client\nremote vpn.example\nauth-user-pass\n");
	write_file(vpn, QStringLiteral("client\nremote vpn.example\nca ca.crt\nup /x\n"));
	view.add_vpn_file(vpn);
	check(said.contains(QStringLiteral("line 3 `ca`")) && !QFile::exists(stored) ? QStringLiteral("refused")
	                                                                             : said,
	    QStringLiteral("refused"), "an OpenVPN file that needs another file is refused, with the line");
	/* The first answer is to leaving the script out, the others the login. */
	write_file(vpn, QStringLiteral("up /etc/openvpn/update-resolv-conf\n") + text);
	answers << QStringLiteral("yes") << QStringLiteral("ann") << QStringLiteral("pass word");
	answering.start(10);
	view.add_vpn_file(vpn);
	QFile kept(stored);
	QFile login(stored + QStringLiteral(".login"));
	check(kept.open(QIODevice::ReadOnly) ? QString::fromUtf8(kept.readAll()) : said, text,
	    "and one that runs a script is kept without it, once somebody says so");
	check(login.open(QIODevice::ReadOnly) ? QString::fromUtf8(login.readAll()).trimmed() : said,
	    QStringLiteral("pass word"), "  with the login it asks for");
	write_file(vpn, text + QString(65536, QLatin1Char('#')));
	view.add_vpn_file(vpn);
	check(said.contains(QStringLiteral("65536")) ? QStringLiteral("refused") : said,
	    QStringLiteral("refused"), "one that is too long is refused, not cut");

	auto *remove = view.findChild<QAction *>(QStringLiteral("tunnel_remove"));
	reread();
	check(QString::fromLatin1(select(table, QStringLiteral("ipsec0")) && !remove->isEnabled() ? "no" : "yes"),
	    QStringLiteral("no"), "strongSwan's tunnel is not one to remove here");
	select(table, QStringLiteral("wg9"));
	answers << QStringLiteral("yes");
	looks = 0;
	answering.start(10);
	remove->trigger();
	check(said.contains(QStringLiteral("was not added as a file here")) ? QStringLiteral("refused") : said,
	    QStringLiteral("refused"), "nor is one somebody wrote by hand");
	select(table, QStringLiteral("office"));
	answers << QStringLiteral("yes");
	looks = 0;
	answering.start(10);
	remove->trigger();
	check(QFile::exists(stored) || QFile::exists(stored + QStringLiteral(".login")) ||
	              QFile::exists(etc + QStringLiteral("/conf.d/office.conf"))
	          ? said : QStringLiteral("gone"),
	    QStringLiteral("gone"), "and one taken in goes with its file and its login");

	/* A workplace's VPN (10.1215) is a server and a login, and no file: its form, and the
	 * `interface` block it is no use without. */
	{
		ncfg_device_dialog form(&connection, QString());
		auto field = [&form](const char *name) {
			return form.findChild<QLineEdit *>(QString::fromLatin1(name));
		};
		auto there = [&etc](const char *name) {
			QFile file(etc + QLatin1Char('/') + QString::fromLatin1(name));
			return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll()).simplified()
			                                      : QStringLiteral("<none>");
		};
		auto *maker = form.findChild<QComboBox *>(QStringLiteral("device_vpn_protocol"));

		form.choose_kind(QStringLiteral("openconnect"));
		field("device_name")->setText(QStringLiteral("work0"));
		field("device_server")->setText(QStringLiteral("vpn.example.com"));
		maker->setCurrentIndex(maker->findData(QStringLiteral("gp")));
		field("device_password")->setText(QStringLiteral("pass word"));
		QMetaObject::invokeMethod(&form, "submit");
		check(there("conf.d/device-work0.conf"), QStringLiteral("<none>"),
		    "a workplace's VPN with a password and no name is not written");
		field("device_username")->setText(QStringLiteral("ann"));
		QMetaObject::invokeMethod(&form, "submit");
		check(there("secrets/vpn-work0"), QStringLiteral("pass word"), "with both, its password is stored");
		check(there("conf.d/device-work0.conf").contains(QStringLiteral("openconnect { server = "
		          "\"vpn.example.com\" protocol = \"gp\" username = \"ann\" password = "
		          "\"@secret:vpn-work0\" }"))
		          ? QStringLiteral("written") : there("conf.d/device-work0.conf"),
		    QStringLiteral("written"), "  and its block names it");
		check(there("conf.d/interface-work0.conf").contains(QStringLiteral("config = \"reported\""))
		          ? QStringLiteral("written") : there("conf.d/interface-work0.conf"),
		    QStringLiteral("written"), "  with the interface that takes its address");
		ncfg_device_dialog again(&connection, QStringLiteral("work0"));
		auto shown = [&again](const char *name) {
			return again.findChild<QLineEdit *>(QString::fromLatin1(name))->text();
		};
		check(shown("device_server") + QLatin1Char(' ') + shown("device_username") + QLatin1Char(' ') +
		          again.findChild<QComboBox *>(QStringLiteral("device_vpn_protocol"))->currentData().toString(),
		    QStringLiteral("vpn.example.com ann gp"), "opened again, it shows what was written");
		reread();
		select(table, QStringLiteral("work0"));
		check(view.findChild<QPushButton *>(QStringLiteral("tunnel_up"))->isEnabled()
		          ? QStringLiteral("yes") : QStringLiteral("no"),
		    QStringLiteral("yes"), "and it is a tunnel to bring up");

		/* One a person signs in to (10.1217): `ncfg tunnel login` asks by the dialog, here
		 * a stand-in that wants a password and then a code. */
		const QString fakes = work.path() + QStringLiteral("/fakes");
		QDir().mkpath(fakes);
		write_file(fakes + QStringLiteral("/ncfg"), QStringLiteral(
		    "#!/bin/sh\necho POST https://vpn.example.com/\n"
		    "printf 'Please enter your password.\\nPassword:'; read -r one\n"
		    "printf 'Please enter the code.\\nPassword:'; read -r two\n"
		    "[ \"$*:$one:$two\" = 'tunnel login work0:pass word:123456' ] && echo signed in && exit 0\n"
		    "echo Login failed.; echo Failed to complete authentication; "
		    "echo 'ncfg: not signed in; openconnect says why above'; exit 1\n"));
		QFile::setPermissions(fakes + QStringLiteral("/ncfg"),
		    QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
		qputenv("PATH", fakes.toUtf8() + ":" + qgetenv("PATH"));
		for (const char *code : { "123456", "654321" }) {
			ncfg_vpn_sign_in sign_in(QStringLiteral("work0"));
			auto *answer = sign_in.findChild<QLineEdit *>(QStringLiteral("vpn_sign_in_answer"));
			auto *go = sign_in.findChild<QPushButton *>(QStringLiteral("vpn_sign_in_go"));
			auto *asked = sign_in.findChild<QLabel *>(QStringLiteral("vpn_sign_in_said"));
			QStringList questions;
			QStringList given = { QStringLiteral("pass word"), QString::fromLatin1(code) };
			bool        hidden = true;
			waited.restart();
			sign_in.show();
			while (waited.elapsed() < 10000 && sign_in.isVisible() &&
			       !asked->text().contains(QStringLiteral("Login failed"))) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
				if (answer->isEnabled() && !given.isEmpty()) {
					questions << asked->text();
					hidden = hidden && answer->echoMode() == QLineEdit::Password;
					answer->setText(given.takeFirst());
					go->click();
				}
			}
			if (questions.size() == 2 && code[0] == '1') {
				check(questions.join(QLatin1Char('|')).simplified(), QStringLiteral(
				          "Please enter your password. Password:|Please enter the code. Password:"), "a sign-in asks what the server asks, in turn");
				check(hidden ? QStringLiteral("yes") : QStringLiteral("no"), QStringLiteral("yes"),
				    "  with what is typed hidden");
			}
			check(sign_in.result() == QDialog::Accepted ? QStringLiteral("in") : asked->text().simplified(),
			    code[0] == '1' ? QStringLiteral("in") : QStringLiteral("Not signed in. Login failed."),
			    code[0] == '1' ? "  and is done once the server is" : "  and one turned down says why");
		}
	}

	daemon.kill();
	daemon.waitForFinished(5000);

	if (failures) {
		fprintf(stderr, "tunnel_buttons: %d check(s) failed\n", failures);
		return 1;
	}
	fprintf(stderr, "tunnel_buttons: all checks passed\n");
	return 0;
}
