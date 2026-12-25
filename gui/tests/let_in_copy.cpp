/*
 * let_in_copy.cpp -- what "Let somebody in" gives to copy is taken off the
 * clipboard again (project.md 10.1125).
 *
 * WHY THIS EXISTS
 *   The dialog shows a visitor's name, password and code once, and its Copy
 *   put them on the clipboard and left them there: in a clipboard manager's
 *   history, in the next paste anywhere, for as long as the session lasted.
 *   It copies by qtkit_copy_secret now, which marks the text as a secret for
 *   whatever keeps a history and takes it away after half a minute. So the
 *   button is pressed, the clipboard read, and read again past the half
 *   minute.
 *
 * HOW IT STOPS
 *   No daemon is asked: the dialog is built and its answer written into it.
 *   The one wait is an event loop ended by a single-shot timer at 31 seconds.
 */

#include "../src/let_in_dialog.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QClipboard>
#include <QEventLoop>
#include <QLabel>
#include <QMimeData>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTimer>

#include <cstdio>
#include <cstdlib>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "let_in_copy: %-58s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

int main(int argc, char **argv)
{
	QTemporaryDir empty;
	setenv("XDG_RUNTIME_DIR", qPrintable(empty.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(empty.path()), 1);
	QApplication app(argc, argv);

	ncfg_connection    connection;
	ncfg_let_in_dialog dialog(&connection);
	auto              *given = dialog.findChild<QLabel *>(QStringLiteral("let_in_given"));
	auto              *copy = dialog.findChild<QPushButton *>(QStringLiteral("let_in_copy"));
	const QString      secret = QStringLiteral("name: guest\npassword: correct horse\ncode: 1234");

	check(given && copy, "the dialog has its answer and its Copy");
	if (!given || !copy) {
		return 1;
	}
	given->setText(secret);
	dialog.show();
	copy->show();
	QApplication::processEvents();
	copy->click();

	const QMimeData *data = QApplication::clipboard()->mimeData();
	check(QApplication::clipboard()->text() == secret, "Copy puts what was given on the clipboard",
	      QApplication::clipboard()->text());
	check(data && data->data(QStringLiteral("x-kde-passwordManagerHint")) == "secret",
	      "marked as a secret, for a clipboard's history");

	QEventLoop wait;
	QTimer::singleShot(31000, &wait, &QEventLoop::quit);
	wait.exec();
	check(QApplication::clipboard()->text().isEmpty(), "and gone from it after half a minute",
	      QApplication::clipboard()->text());

	fprintf(stderr, "let_in_copy: %s\n", failures ? "some checks FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
