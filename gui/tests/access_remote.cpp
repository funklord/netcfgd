/*
 * access_remote.cpp -- the access view on a window showing another host
 * (project.md 10.1025).
 *
 * WHY THIS EXISTS
 *   The view reads the policy of the machine the window shows. Before
 *   10.1025 its Administrator Mode started a root helper on *this* machine
 *   whatever that was, so on a window opened at another host Apply wrote that
 *   host's policy into this one. What must hold: on another host no elevator
 *   runs, and each grant goes to that host as `ncfg control user ... --at
 *   HOST`, a removed one as `default`.
 *
 *   PATH is the harness: a fake `pkexec` that records it ran, and a fake
 *   `ncfg` that records its arguments and succeeds. No daemon, no fuzznetd:
 *   `XDG_RUNTIME_DIR` and `NCFG_RUN_DIR` name an empty directory.
 *
 * HOW IT STOPS: each wait is a bounded event loop (5 s); the fakes exit at
 * once. The directory is a QTemporaryDir.
 */

#include "../src/access_view.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QFile>
#include <QMetaObject>
#include <QPushButton>
#include <QTemporaryDir>

#include <cstdio>
#include <cstdlib>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "access_remote: %-56s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

static void write_script(const QString &path, const QByteArray &body)
{
	QFile file(path);

	if (file.open(QIODevice::WriteOnly)) {
		file.write(body);
		file.close();
		file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
	}
}

static QByteArray read_all(const QString &path)
{
	QFile file(path);

	return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

int main(int argc, char **argv)
{
	QTemporaryDir dir;
	const QString log = dir.path() + QStringLiteral("/log");

	setenv("XDG_RUNTIME_DIR", qPrintable(dir.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(dir.path()), 1);
	setenv("ACCESS_LOG", qPrintable(log), 1);
	setenv("PATH", qPrintable(dir.path() + QStringLiteral(":/usr/bin:/bin")), 1);
	write_script(dir.path() + QStringLiteral("/pkexec"),
	             "#!/bin/sh\necho pkexec >> \"$ACCESS_LOG.elevated\"\necho 'ready uid=0'\ncat\n");
	write_script(dir.path() + QStringLiteral("/ncfg"),
	             "#!/bin/sh\necho \"$*\" >> \"$ACCESS_LOG\"\nexit 0\n");

	QApplication app(argc, argv);
	const QString key = QString(64, QLatin1Char('e'));
	ncfg_connection connection;
	QString error;

	check(connection.open_at(key, &error), "a connection opens on another host", error);
	ncfg_access_view view(&connection);
	auto *apply = view.findChild<QPushButton *>(QStringLiteral("access_apply"));
	auto *add = view.findChild<QPushButton *>(QStringLiteral("access_user_add"));
	auto *name = view.findChild<QComboBox *>(QStringLiteral("access_user_name"));
	auto *tier = view.findChild<QComboBox *>(QStringLiteral("access_view"));

	QMetaObject::invokeMethod(&view, "unlock");
	app.processEvents();
	check(read_all(log + QStringLiteral(".elevated")).isEmpty(),
	      "on another host, no elevator runs here");
	check(apply && apply->isEnabled() && tier && !tier->isEnabled(),
	      "  its grants open for editing, its three tiers stay shut");
	if (!apply || !add || !name) {
		check(false, "the view has its controls");
		return 1;
	}
	name->setCurrentText(QStringLiteral("nobody"));
	add->click();
	apply->click();
	QElapsedTimer waited;
	waited.start();
	while (!apply->isEnabled() && waited.elapsed() < 5000) {
		app.processEvents(QEventLoop::AllEvents, 50);
	}
	const QByteArray said = read_all(log);
	check(said.contains(("control user nobody laptop --at " + key).toUtf8()),
	      "Apply sends the grant to that host by ncfg --at", QString::fromUtf8(said));
	check(read_all(log + QStringLiteral(".elevated")).isEmpty(), "  and nothing ran as root here");

	if (failures) {
		fprintf(stderr, "access_remote: %d check(s) FAILED\n", failures);
		return 1;
	}
	fprintf(stderr, "access_remote: all checks passed\n");
	return 0;
}
