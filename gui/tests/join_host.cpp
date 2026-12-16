/*
 * join_host.cpp -- the desktop's "Another host..." button (doc/journal.md 10.735).
 *
 * WHY THIS EXISTS
 *   A desktop opens on this machine, and this button is how one reaches a host
 *   elsewhere: it asks for a code and runs `ncfg join`. What must hold: it is
 *   offered on a machine that has no host in its box, a key said by `ncfg join`
 *   lands in the box and is chosen, and a refusal is said in ncfg's words and
 *   leaves the box as it was. `note` hears only the pane in front, so the first
 *   version's sentences reached nobody, and this is what found that.
 *
 *   And the other code (10.1049): one that logs in runs `ncfg visit`, which is the
 *   visit. The password reaches it by its input and not its arguments, the
 *   machine is in the box for as long as it runs, and is gone when it ends.
 *
 *   `ncfg` is a script here, first on the PATH, so nothing joins anything.
 *
 * HOW IT STOPS: every wait is a count of event-loop turns, and the script exits
 * at once, or as a visit within ten seconds. The directory is QTemporaryDir's.
 */

#include "../src/another_host_dialog.h"
#include "../src/main_window.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QComboBox>
#include <QDeadlineTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTimer>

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

/* Answers the dialog the button is about to open, once it is up. */
static void answer_with(const QString &code, const QString &name = QString(),
    const QString &password = QString())
{
	QTimer::singleShot(50, qApp, [=]() {
		for (QWidget *widget : QApplication::topLevelWidgets()) {
			if (auto *dialog = qobject_cast<ncfg_another_host_dialog *>(widget)) {
				dialog->findChild<QLineEdit *>(QStringLiteral("code"))->setText(code);
				dialog->findChild<QLineEdit *>(QStringLiteral("login_name"))->setText(name);
				dialog->findChild<QLineEdit *>(QStringLiteral("password"))->setText(password);
				dialog->accept();
				return;
			}
		}
	});
}

static QString text_of(const QString &path)
{
	QFile file(path);

	return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll()) : QString();
}

/* What the dialog asks for, which follows the code and the machine chosen. */
static void check_dialog(const QString &key)
{
	ncfg_another_host_dialog dialog;
	auto *known = dialog.findChild<QComboBox *>(QStringLiteral("visited"));
	auto *code = dialog.findChild<QLineEdit *>(QStringLiteral("code"));
	auto *name = dialog.findChild<QLineEdit *>(QStringLiteral("login_name"));
	auto *word = dialog.findChild<QLineEdit *>(QStringLiteral("password"));

	dialog.show();
	check(known->isHidden() && !code->isHidden() && name->isHidden() && word->isHidden(),
	      "the dialog asks for a code, and no more until it has one");
	code->setText(QStringLiteral("FZI1:ABC"));
	check(name->isHidden() && !dialog.visits(), "  a code that joins needs nothing else");
	code->setText(QStringLiteral(" FZL1:AB\nCD "));
	check(!name->isHidden() && !word->isHidden() && dialog.visits() &&
	          dialog.where() == QStringLiteral("FZL1:ABCD"),
	      "  one that logs in takes a name and a password, pasted in lines or not",
	      dialog.where());
	dialog.set_known(QStringLiteral("[{\"host\":\"%1\",\"where\":\"192.0.2.7:48090\","
	                                "\"principal\":\"login:al\",\"name\":\"Cabin\",\"password\":true},"
	                                "{\"host\":\"%2\",\"where\":\"192.0.2.8:48090\","
	                                "\"principal\":\"fuzznet:ab\",\"name\":\"\",\"password\":false}]")
	                     .arg(key, QString(64, QLatin1Char('c'))).toUtf8());
	known->setCurrentIndex(1);
	check(!known->isHidden() && known->currentText() == QStringLiteral("Cabin") && code->isHidden() &&
	          name->text() == QStringLiteral("al") && !word->isHidden() && dialog.where() == key,
	      "  a machine from before is there by its name, and asks for the password");
	known->setCurrentIndex(2);
	check(name->isHidden() && word->isHidden() && dialog.visits() && dialog.login_name().isEmpty(),
	      "  and one entered by one's own key for nothing");
	dialog.set_known(QByteArray("ncfg: no such thing"));
	check(known->count() == 3, "  and what is no list adds nothing");
}

template <typename done_t> static bool wait_for(done_t done)
{
	QDeadlineTimer deadline(5000);

	while (!done() && !deadline.hasExpired()) {
		QApplication::processEvents(QEventLoop::AllEvents, 20);
	}
	return done();
}

static bool window_says(ncfg_main_window &window, const QString &words)
{
	for (QLabel *label : window.findChildren<QLabel *>()) {
		if (label->text().contains(words)) {
			return true;
		}
	}
	return false;
}

int main(int argc, char **argv)
{
	QTemporaryDir empty;
	const QByteArray path = qgetenv("PATH");
	const QString key = QStringLiteral(
	    "abababababababababababababababababababababababababababababababab");

	const QString away(64, QLatin1Char('d'));

	setenv("HOME", qPrintable(empty.path()), 1);
	setenv("XDG_RUNTIME_DIR", qPrintable(empty.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(empty.path()), 1);
	setenv("PATH", qPrintable(empty.path() + QStringLiteral(":") + QString::fromUtf8(path)), 1);
	{
		QFile script(empty.path() + QStringLiteral("/ncfg"));

		if (!script.open(QIODevice::WriteOnly)) {
			check(false, "a script stands in for ncfg");
			return 1;
		}
		script.write(QStringLiteral("#!/bin/sh\n"
		                            "here=${0%/*}\n"
		                            "if [ \"$1\" = visit ]; then\n"
		                            "[ \"$2\" = --json ] && { echo '[]'; exit 0; }\n"
		                            "echo \"$*\" > $here/args; read -r p; echo \"$p\" > $here/word\n"
		                            "[ \"$p\" = right ] || { echo 'ncfg: not let in' >&2; exit 1; }\n"
		                            "echo in at %2\n"
		                            "n=0; while [ ! -e $here/end ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done\n"
		                            "echo 'ncfg: the visit ended' >&2; exit 1; fi\n"
		                            "[ \"$1\" = status ] && { echo '{\"hostname\":\"nas\"}'; exit 0; }\n"
		                            "[ \"$1\" = join ] || exit 3\n"
		                            "[ \"$2\" = GOOD ] && { echo %1; exit 0; }\n"
		                            "echo 'ncfg: that code is spent' >&2\nexit 1\n")
		                 .arg(key, away).toUtf8());
		script.close();
		script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
	}
	QApplication app(argc, argv);
	ncfg_connection connection;
	ncfg_main_window window(&connection);
	/* Shown, or every button reads as hidden whatever the window did. */
	window.show();
	auto *nodes = window.findChild<QComboBox *>(QStringLiteral("hosts"));
	auto *button = window.findChild<QPushButton *>(QStringLiteral("join_host"));

	check(nodes && nodes->count() == 1 && button != nullptr,
	      "a desktop with no host in its box offers the button");
	if (!nodes || !button) {
		return 1;
	}

	check_dialog(key);

	answer_with(QStringLiteral("BAD"));
	button->click();
	check(wait_for([&]() { return button->isEnabled() && window_says(window, QStringLiteral("spent")); }),
	      "a refused code is said in ncfg's words, and the button is back");
	check(nodes->count() == 1, "  and the box is as it was");

	answer_with(QString());
	button->click();
	check(wait_for([&]() { return button->isEnabled(); }) && nodes->count() == 1,
	      "an empty code asks nothing");

	answer_with(QStringLiteral("GOOD"));
	button->click();
	check(wait_for([&]() { return nodes->findData(key) >= 0; }) &&
	          nodes->currentData().toString() == key,
	      "the key `ncfg join` says lands in the box, chosen");
	check(wait_for([&]() { return nodes->currentText().startsWith(QStringLiteral("nas (")); }),
	      "  by the name that host gives itself", nodes->currentText());
	check(wait_for([&]() { return button->isEnabled(); }) && !button->isHidden(),
	      "  and the button stays, as a machine may yet be logged in to");

	answer_with(QStringLiteral("FZL1:CODE"), QStringLiteral("al"), QStringLiteral("wrong"));
	button->click();
	check(wait_for([&]() { return window_says(window, QStringLiteral("not let in")); }) &&
	          nodes->findData(away) < 0 && button->isEnabled(),
	      "a login refused is said in ncfg's words, and the box is as it was");

	answer_with(QStringLiteral("FZL1:CODE"), QStringLiteral("al"), QStringLiteral("right"));
	button->click();
	check(wait_for([&]() { return nodes->currentData().toString() == away; }),
	      "a machine logged in at is in the box, chosen");
	check(text_of(empty.path() + QStringLiteral("/args")) == QStringLiteral("visit FZL1:CODE al\n") &&
	          text_of(empty.path() + QStringLiteral("/word")) == QStringLiteral("right\n"),
	      "  the password given by its input, and not among its arguments",
	      text_of(empty.path() + QStringLiteral("/args")));
	{
		QFile end(empty.path() + QStringLiteral("/end"));

		check(end.open(QIODevice::WriteOnly), "the visit is ended at the other side");
	}
	check(wait_for([&]() { return nodes->findData(away) < 0; }) &&
	          nodes->currentIndex() == 0 && window_says(window, QStringLiteral("no longer logged in")),
	      "  and the window is back on this machine, and says so");

	if (failures == 0) {
		fprintf(stderr, "join_host: all checks passed\n");
	} else {
		fprintf(stderr, "join_host: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
