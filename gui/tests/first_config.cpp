/*
 * first_config.cpp -- a first configuration from how the machine runs, in the
 * window (project.md 10.1087).
 *
 * A stand-in `ncfg` answers `draft` with a configuration, or with the refusal
 * `ncfg draft` gives for a machine on wifi, and records `draft write`; a
 * stand-in pkexec runs what it is given, as the real one does once root is
 * granted. Asked: the draft is shown before anything is kept, keeping it runs
 * `ncfg draft write` as root, and a refusal is shown in its own words with
 * nothing to keep.
 */
#include "../src/draft_dialog.h"

#include <QApplication>
#include <functional>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTemporaryDir>

#include <cstdio>
#include <cstdlib>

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

static bool wait_until(const std::function<bool()> &done)
{
	QElapsedTimer waited;

	waited.start();
	while (!done() && waited.elapsed() < 10000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
	}
	return done();
}

static bool write_program(const QString &path, const char *text)
{
	QFile file(path);

	if (!file.open(QIODevice::WriteOnly) || file.write(text) < 0) {
		return false;
	}
	file.close();
	return file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
}

int main(int argc, char **argv)
{
	QTemporaryDir bin;
	const QString log = bin.path() + QStringLiteral("/log");

	setenv("PATH", qPrintable(bin.path() + QStringLiteral(":") + QString::fromUtf8(getenv("PATH"))), 1);
	setenv("FIRST_LOG", qPrintable(log), 1);
	setenv("FIRST_MODE", "cable", 1);
	unsetenv("SUDO_ASKPASS");
	check(write_program(bin.path() + QStringLiteral("/ncfg"),
	                    "#!/bin/sh\n"
	                    "[ \"$1\" = draft ] || exit 2\n"
	                    "if [ \"$2\" = write ]; then echo \"$*\" >> \"$FIRST_LOG\"; "
	                    "echo 'wrote 2 files to /etc/netcfgd/conf.d, and /etc/netcfgd/netcfgd.conf says what they are'; "
	                    "exit 0; fi\n"
	                    "[ \"$FIRST_MODE\" = wifi ] && { echo 'ncfg: the default route leaves by wlan0, which a "
	                    "draft cannot configure' >&2; exit 1; }\n"
	                    "printf 'interface eth0 {\\n\\tconfig = \"dhcp\"\\n}\\n'\n") &&
	          write_program(bin.path() + QStringLiteral("/pkexec"), "#!/bin/sh\nexec \"$@\"\n"),
	      "the stand-in ncfg and pkexec are written");

	QApplication app(argc, argv);

	{
		ncfg_draft_dialog dialog;
		bool              ended = false, written = false;

		QObject::connect(&dialog, &ncfg_draft_dialog::kept, &dialog, [&](bool kept) {
			ended = true;
			written = kept;
		});
		dialog.show();
		auto *keep = dialog.findChild<QPushButton *>(QStringLiteral("draft_keep"));
		auto *text = dialog.findChild<QPlainTextEdit *>(QStringLiteral("draft_text"));

		check(wait_until([&]() { return keep && keep->isEnabled(); }) && text &&
		          text->toPlainText().contains(QStringLiteral("config = \"dhcp\"")),
		      "the draft is shown, and may be kept", dialog.said());
		check(!QFile::exists(log), "  and nothing is kept before it is asked for");
		if (keep) {
			keep->click();
		}
		QFile kept_log(log);
		check(wait_until([&]() { return ended; }) && written && kept_log.open(QIODevice::ReadOnly) &&
		          kept_log.readAll().trimmed() == "draft write" &&
		          dialog.said().startsWith(QStringLiteral("wrote 2 files")),
		      "Keep it runs `ncfg draft write` as root, and says what it wrote", dialog.said());
		check(keep && !keep->isEnabled(), "  and is not offered twice");
	}

	setenv("FIRST_MODE", "wifi", 1);
	{
		ncfg_draft_dialog dialog;
		auto             *keep = dialog.findChild<QPushButton *>(QStringLiteral("draft_keep"));

		dialog.show();
		check(wait_until([&]() { return dialog.said().startsWith(QStringLiteral("the default route")); }) &&
		          keep && !keep->isEnabled(),
		      "a machine a draft cannot carry is told why, in ncfg's words, with nothing to keep",
		      dialog.said());
	}

	unsetenv("PATH");
	setenv("PATH", "/nonexistent", 1);
	{
		ncfg_draft_dialog dialog;

		dialog.show();
		check(wait_until([&]() { return dialog.said().contains(QStringLiteral("could not be run")); }),
		      "with no ncfg to run, that is said", dialog.said());
	}

	if (failures) {
		fprintf(stderr, "first_config: %d check(s) FAILED\n", failures);
		return 1;
	}
	fprintf(stderr, "first_config: all checks passed\n");
	return 0;
}
