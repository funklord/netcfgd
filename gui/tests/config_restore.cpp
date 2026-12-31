/*
 * config_restore.cpp -- a past configuration and a backup, from the window
 * (project.md 10.1165).
 *
 * The files tab and its dialog against a real daemon: what stood is listed, what
 * going back would change is shown first, a restore reaches the machine, and all
 * of it goes back unless kept -- netcfgd.conf with the drop-ins. Then a backup
 * saved, a file that is none refused, and the same on a machine that has applied
 * nothing yet, which has to be asked since nothing can undo it there.
 *
 * **As root in a namespace of its own only**, NCFG_COUNTS_NAMESPACE saying so,
 * as firewall_counts.cpp has it: `unshare -rn`. Anywhere else it skips.
 *
 * HOW IT STOPS: one daemon at a time, killed at the end; every wait is bounded.
 */

#include "../src/config_view.h"
#include "../src/history_dialog.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <cstdio>
#include <functional>
#include <unistd.h>

static int     failures;
static QString etc;
static QString state;
static QString home;

static void check(bool ok, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "config_restore: %-66s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok && !detail.isEmpty()) {
		fprintf(stderr, "    %s\n", qPrintable(detail));
	}
	failures += ok ? 0 : 1;
}

static bool until(const std::function<bool()> &holds, int milliseconds = 15000)
{
	QElapsedTimer waited;

	waited.start();
	while (!holds() && waited.elapsed() < milliseconds) {
		QCoreApplication::processEvents();
		QThread::msleep(20);
	}
	return holds();
}

static bool write_file(const QString &path, const QByteArray &text)
{
	QFile file(path);

	return file.open(QIODevice::WriteOnly) && file.write(text) == text.size();
}

static QByteArray read_file(const QString &path)
{
	QFile file(path);

	return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray("(not there)");
}

static QByteArray lan(const char *address)
{
	return QByteArray("interface d0 {\n\tconfig = \"") + address + "\"\n}\n";
}

static bool has_address(const char *address)
{
	QProcess one;

	one.start(QStringLiteral("ip"), { QStringLiteral("-4"), QStringLiteral("-o"), QStringLiteral("addr"),
	                                  QStringLiteral("show"), QStringLiteral("dev"), QStringLiteral("d0") });
	one.waitForFinished(5000);
	return one.readAllStandardOutput().contains(address);
}

static void start(QProcess *daemon)
{
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();

	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), state);
	environment.insert(QStringLiteral("NCFG_STATE_DIR"), state + QStringLiteral("/state"));
	environment.insert(QStringLiteral("HOME"), home);
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), home);
	environment.insert(QStringLiteral("NCFG_RESOLV_CONF"), home + QStringLiteral("/resolv"));
	daemon->setProcessEnvironment(environment);
	daemon->setStandardErrorFile(home + QStringLiteral("/log"));
	daemon->start(QStringLiteral(NETCFGD_BINARY), {});
}

static void stop(QProcess *daemon)
{
	daemon->terminate();
	if (!daemon->waitForFinished(5000)) {
		daemon->kill();
		daemon->waitForFinished();
	}
}

/* The dialog's parts, and the row that names FILE in what changed. */
struct parts {
	explicit parts(ncfg_history_dialog *dialog)
	    : dialog(dialog), grid(dialog->findChild<QTableWidget *>()),
	      difference(dialog->findChild<QPlainTextEdit *>(QStringLiteral("history_difference"))),
	      said(dialog->findChild<QLabel *>(QStringLiteral("history_said"))),
	      title(dialog->findChild<QLabel *>(QStringLiteral("history_title"))),
	      restore(dialog->findChild<QPushButton *>(QStringLiteral("history_restore"))),
	      keep(dialog->findChild<QPushButton *>(QStringLiteral("history_keep"))),
	      back(dialog->findChild<QPushButton *>(QStringLiteral("history_back")))
	{
	}
	void settle() const { (void)until([this]() { return !dialog->reading(); }); }
	bool choose(const QString &number) const
	{
		settle();
		for (int row = 0; row < grid->rowCount(); row++) {
			if (grid->item(row, 0)->text() == number) {
				grid->selectRow(row);
				QCoreApplication::processEvents();
				settle();
				return true;
			}
		}
		return false;
	}
	ncfg_history_dialog *dialog;
	QTableWidget        *grid;
	QPlainTextEdit      *difference;
	QLabel              *said;
	QLabel              *title;
	QPushButton         *restore;
	QPushButton         *keep;
	QPushButton         *back;
};

static void past_ones(ncfg_connection *connection)
{
	const QString drop_in = etc + QStringLiteral("/conf.d/lan.conf");
	const QString main_file = etc + QStringLiteral("/netcfgd.conf");
	QString       error;

	check(connection->config_put(QStringLiteral("lan"), QString::fromUtf8(lan("192.0.2.20/24")), true,
	                             &error) &&
	          until([]() { return has_address("192.0.2.20/24"); }), "a change is made", error);
	QList<ncfg_past_config_row> rows;
	bool                        undo = false;
	check(until([&]() { return connection->config_history(&rows, &undo, &error) && rows.size() == 2; }) &&
	          undo, "  and both stood", error);
	(void)write_file(main_file, "# by mistake\ndevice \"d0\" { kind = \"dummy\" }\n");

	ncfg_config_view view(connection);
	auto            *button = view.findChild<QPushButton *>(QStringLiteral("config_history"));
	check(button != nullptr, "the files tab leads to them");
	view.show();
	if (button) {
		button->click();
	}
	auto *dialog = view.findChild<ncfg_history_dialog *>();
	check(dialog != nullptr, "  and opens the dialog");
	if (!dialog) {
		return;
	}
	const parts on(dialog);

	on.settle();
	check(on.grid->rowCount() == 2 && !on.restore->isEnabled(), "it lists both, and none is chosen");
	check(on.grid->item(0, 2)->text() == QStringLiteral("root") &&
	          on.grid->item(0, 3)->text() == QStringLiteral("conf.d/lan.conf"),
	      "  the newest first, by whom and what changed");
	check(on.choose(QStringLiteral("1")) && on.restore->isEnabled() &&
	          on.difference->toPlainText().contains(QStringLiteral("- \tconfig = \"192.0.2.20/24\"")) &&
	          on.difference->toPlainText().contains(QStringLiteral("- # by mistake")),
	      "choosing one shows what it would change", on.difference->toPlainText());
	on.restore->click();
	check(until([]() { return has_address("192.0.2.10/24"); }) &&
	          read_file(main_file).startsWith("# the machine"), "restored, the machine has it",
	      on.said->text());
	check(!on.keep->isHidden() && !on.back->isHidden() && on.restore->isHidden(),
	      "  and it asks to be kept");
	check(on.said->text().contains(QStringLiteral("does not have: cafe")),
	      "  and names the secret that is not there", on.said->text());
	QCoreApplication::processEvents();
	check(on.said->height() >= on.said->heightForWidth(on.said->width()), "  in full sight",
	      QStringLiteral("%1 of %2").arg(on.said->height()).arg(on.said->heightForWidth(on.said->width())));
	on.back->click();
	check(until([]() { return has_address("192.0.2.20/24"); }) &&
	          read_file(drop_in) == lan("192.0.2.20/24") &&
	          read_file(main_file).startsWith("# by mistake"), "undone, every file is back", on.said->text());
	on.settle();

	(void)on.choose(QStringLiteral("2"));
	(void)on.choose(QStringLiteral("1"));
	on.restore->click();
	(void)until([]() { return has_address("192.0.2.10/24"); });
	/* The apply answers a moment after the address: a confirm before it is refused. */
	(void)until([&]() {
		if (on.keep->isHidden()) {
			return true;
		}
		on.keep->click();
		return on.keep->isHidden();
	});
	check(on.said->text().startsWith(QStringLiteral("Kept.")), "restored again, and kept", on.said->text());
	check(until([&]() { return !dialog->reading() && on.grid->rowCount() == 3; }),
	      "  which is one more that stood");
	(void)on.choose(QStringLiteral("3"));
	check(!on.restore->isEnabled() && on.title->text().contains(QStringLiteral("there is now")),
	      "the one there is now is not offered", on.title->text());
	/* Files that differ and say what is in force: undone all the same. */
	const QByteArray stood = read_file(main_file);
	(void)write_file(main_file, "# only a comment\ndevice \"d0\" { kind = \"dummy\" }\n");
	(void)on.choose(QStringLiteral("2"));
	(void)on.choose(QStringLiteral("3"));
	on.restore->click();
	const bool restored = read_file(main_file).startsWith("# the machine");
	(void)until([&]() {
		if (!on.back->isHidden()) {
			on.back->click();
		}
		return on.back->isHidden();
	});
	check(restored && read_file(main_file).startsWith("# only a comment"),
	      "one that changes no more than a comment is undone as well", on.said->text());
	(void)write_file(main_file, stood);
	dialog->close();
}

static void a_backup(ncfg_connection *connection, const QString &path)
{
	ncfg_history_dialog dialog(connection);
	const parts         on(&dialog);

	dialog.save_backup(path);
	QProcess tar;
	tar.start(QStringLiteral("tar"), { QStringLiteral("-tf"), path });
	tar.waitForFinished(5000);
	QStringList names = QString::fromUtf8(tar.readAllStandardOutput())
	                        .split(QLatin1Char('\n'), Qt::SkipEmptyParts);
	names.sort();
	check(names == QStringList{ QStringLiteral("conf.d/lan.conf"), QStringLiteral("conf.d/wifi.conf"),
	                            QStringLiteral("netcfgd.conf") },
	      "a backup is a tar of the files", names.join(QLatin1Char(' ')) + on.said->text());
	check((QFile::permissions(path) & (QFileDevice::ReadGroup | QFileDevice::ReadOther)) == 0,
	      "  for its owner alone");
	check(on.said->text().contains(QStringLiteral("No passphrase or key is in it")),
	      "  and says what is not in it", on.said->text());

	const QString other = home + QStringLiteral("/letter.txt");
	(void)write_file(other, "Dear all,\n");
	dialog.open_backup(other);
	on.settle();
	check(!on.restore->isEnabled() && !on.said->text().isEmpty(), "a file that is none is refused",
	      on.said->text());
}

static void a_new_disk(ncfg_connection *connection, const QString &path, const QByteArray &main_text)
{
	ncfg_history_dialog dialog(connection);
	const parts         on(&dialog);
	QString             asked;

	on.settle();
	dialog.open_backup(path);
	on.settle();
	check(on.restore->isEnabled() &&
	          on.title->text() == QStringLiteral("Restoring backup.tar would change:"),
	      "on a new disk the backup shows what it brings", on.title->text() + on.said->text());
	const auto answer = [&](QMessageBox::StandardButton with) {
		QTimer::singleShot(0, &dialog, [&asked, with]() {
			auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());

			if (box) {
				asked = box->text();
				box->button(with)->click();
			}
		});
		on.restore->click();
	};
	answer(QMessageBox::Cancel);
	check(!asked.isEmpty() && !QFile::exists(etc + QStringLiteral("/netcfgd.conf")),
	      "  asks first, as nothing could undo it", asked);
	answer(QMessageBox::Yes);
	check(on.said->text().startsWith(QStringLiteral("Restored.")) && on.keep->isHidden() &&
	          read_file(etc + QStringLiteral("/netcfgd.conf")) == main_text &&
	          read_file(etc + QStringLiteral("/conf.d/lan.conf")) == lan("192.0.2.10/24"),
	      "  and puts every file back", on.said->text());
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	qputenv("PATH", qgetenv("PATH") + ":/usr/sbin:/sbin");
	QApplication app(argc, argv);

	if (geteuid() != 0 || !qEnvironmentVariableIsSet("NCFG_COUNTS_NAMESPACE")) {
		fprintf(stderr, "config_restore: skipping: run it under `unshare -rn` with "
		                "NCFG_COUNTS_NAMESPACE set\n");
		return 0;
	}
	QTemporaryDir    work;
	const QByteArray main_text = "# the machine's\ndevice \"d0\" { kind = \"dummy\" }\n";
	const QString    path = work.path() + QStringLiteral("/home/backup.tar");

	etc = work.path() + QStringLiteral("/etc");
	state = work.path() + QStringLiteral("/run");
	home = work.path() + QStringLiteral("/home");
	QDir().mkpath(etc + QStringLiteral("/conf.d"));
	QDir().mkpath(state);
	QDir().mkpath(home);
	(void)write_file(etc + QStringLiteral("/netcfgd.conf"), main_text);
	(void)write_file(etc + QStringLiteral("/conf.d/lan.conf"), lan("192.0.2.10/24"));
	(void)write_file(etc + QStringLiteral("/conf.d/wifi.conf"),
	    "network \"Cafe\" {\n\twifi {\n\t\tpsk = \"@secret:cafe\"\n\t}\n}\n");

	for (int fresh = 0; fresh < 2; fresh++) {
		QProcess        daemon;
		ncfg_connection connection;
		QString         error;

		start(&daemon);
		if (!until([&]() { return connection.open(state + QStringLiteral("/netcfgd.sock"), &error); }) ||
		    (!fresh && !until([]() { return has_address("192.0.2.10/24"); }))) {
			check(false, "the daemon answers", error +
			    QString::fromUtf8(read_file(home + QStringLiteral("/log"))));
			stop(&daemon);
			break;
		}
		if (fresh) {
			a_new_disk(&connection, path, main_text);
		} else {
			past_ones(&connection);
			a_backup(&connection, path);
		}
		connection.close();
		stop(&daemon);
		QDir(etc).removeRecursively();
		QDir(state).removeRecursively();
		QDir().mkpath(etc);
		QDir().mkpath(state);
	}
	fprintf(stderr, failures ? "config_restore: %d check(s) FAILED\n"
	                         : "config_restore: all checks passed\n", failures);
	return failures ? 1 : 0;
}
