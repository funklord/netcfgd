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
 *   And that the dialog asks for what the other code needs (10.1049): logging in
 *   by one is asked of real nodes in `visit_login` and `tests/live/gui_visit.sh`.
 *
 *   `ncfg` is a script here, first on the PATH, so nothing joins anything.
 *
 * HOW IT STOPS: every wait is a count of event-loop turns, and the script exits
 * at once. The directory is QTemporaryDir's.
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
	{
		ncfg_visited_t one = {};
		ncfg_visited_t two = {};

		qstrncpy(one.host, qPrintable(key), sizeof(one.host));
		qstrncpy(one.where, "192.0.2.7:48090", sizeof(one.where));
		qstrncpy(one.principal, "login:al", sizeof(one.principal));
		qstrncpy(one.name, "Cabin", sizeof(one.name));
		qstrncpy(two.host, qPrintable(QString(64, QLatin1Char('c'))), sizeof(two.host));
		qstrncpy(two.where, "192.0.2.8:48090", sizeof(two.where));
		qstrncpy(two.principal, "fuzznet:ab", sizeof(two.principal));
		dialog.set_known({one, two, one});
	}
	known->setCurrentIndex(1);
	check(!known->isHidden() && known->currentText() == QStringLiteral("Cabin") && code->isHidden() &&
	          name->text() == QStringLiteral("al") && !word->isHidden() && dialog.where() == key,
	      "  a machine from before is there by its name, and asks for the password");
	known->setCurrentIndex(2);
	check(name->isHidden() && word->isHidden() && dialog.visits() && dialog.login_name().isEmpty(),
	      "  and one entered by one's own key for nothing");
	check(known->count() == 3, "  and one listed twice is there once");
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
		                            "[ \"$1\" = status ] && { echo '{\"hostname\":\"nas\"}'; exit 0; }\n"
		                            "[ \"$1\" = join ] || exit 3\n"
		                            "[ \"$2\" = GOOD ] && { echo %1; exit 0; }\n"
		                            "echo 'ncfg: that code is spent' >&2\nexit 1\n")
		                 .arg(key).toUtf8());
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

	if (failures == 0) {
		fprintf(stderr, "join_host: all checks passed\n");
	} else {
		fprintf(stderr, "join_host: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
