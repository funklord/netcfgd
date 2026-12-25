/*
 * visit_focus.cpp -- a dialog shown as a page of a phone's window has the
 * focus in the field it chose (project.md 10.1128).
 *
 * WHY THIS EXISTS
 *   On a phone a dialog is a page over the window (in_window.h), and a
 *   widget's show() gives it no focus where a window's does. The phone's first
 *   screen opens the login for a visitor's code as such a page, and a finger's
 *   tap on Join, under fuzznet's pairing view since 10.1122, gives that button
 *   the focus as it lifts (qtkit's word_committer). The page hid the button while nothing in the dialog
 *   could be seen yet to take the focus on, so it stayed with the hidden
 *   button: the name typed next went nowhere, and the login was refused
 *   (`make hull-phone-visit`). So the tap is made here as a finger's, on
 *   the window, and the focus read while the login is open; then Return in
 *   the code's field, and a question of one line, which chose no field.
 *
 * HOW IT STOPS
 *   No node is reached: HOME and the XDG directories are a QTemporaryDir, so
 *   this user has no host and none is started. Each dialog is read and
 *   cancelled by a single-shot timer from inside its own event loop, and a
 *   timer at 20 seconds ends the program if one is never closed.
 */

#include "../src/another_host_dialog.h"
#include "../src/in_window.h"
#include "../src/layout.h"
#include "../src/phone/pair_page.h"
#include <gui/pair_view.h>

#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_style.h>

#include <QApplication>
#include <QDialog>
#include <QFile>
#include <QInputDialog>
#include <QLineEdit>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

#include <cstdio>
#include <functional>
#include <unistd.h>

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

static QString named(const QWidget *widget)
{
	if (!widget) {
		return QStringLiteral("nothing");
	}
	return QStringLiteral("%1 '%2'%3")
	    .arg(QString::fromLatin1(widget->metaObject()->className()), widget->objectName(),
	         widget->isVisible() ? QString() : QStringLiteral(", hidden"));
}

/* What has the focus while the dialog `run` opens is up, read from inside its
 * own loop; it is cancelled then. Empty where no dialog of that class opened. */
template <typename dialog_class>
static QString focus_while(QWidget *window, const std::function<void()> &run)
{
	QString seen;

	QTimer::singleShot(500, window, [&seen, window]() {
		auto *dialog = window->findChild<dialog_class *>();

		if (!dialog || !dialog->isVisible()) {
			return;
		}
		QWidget *focus = QApplication::focusWidget();

		seen = dialog->isAncestorOf(focus) ? focus->objectName() : QStringLiteral("(outside) ") + named(focus);
		if (seen.isEmpty()) {
			seen = named(focus);
		}
		dialog->reject();
	});
	run();
	return seen;
}

int main(int argc, char **argv)
{
	QTemporaryDir home(QStringLiteral("/tmp/ncf-visit-focus.XXXXXX"));

	qputenv("HOME", QFile::encodeName(home.path()));
	qputenv("XDG_RUNTIME_DIR", QFile::encodeName(home.path()));
	qputenv("XDG_DATA_HOME", QFile::encodeName(home.path()));
	qputenv("XDG_CONFIG_HOME", QFile::encodeName(home.path()));
	if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
		qputenv("QT_QPA_PLATFORM", "offscreen");
	}
	QApplication application(argc, argv);

	/* As the app on a phone: a finger, qtkit's mends, dialogs as pages, and the
	 * mobile fit. */
	qtkit_set_finger(1);
	qtkit_start(application);
	qtkit_set_in_window(true);
	application.installEventFilter(new ncfg_mobile_fit(&application));

	QTimer stuck;
	stuck.setSingleShot(true);
	QObject::connect(&stuck, &QTimer::timeout, []() {
		fprintf(stderr, "visit_focus: a dialog was never closed\n");
		_exit(1);
	});
	stuck.start(20000);

	ncfg_pair_page view(home.path() + QStringLiteral("/no-node.sock"));
	view.resize(420, 820);
	view.show();
	view.activateWindow();
	check(QTest::qWaitForWindowActive(&view), "the first screen is up and in front");
	/* fuzznet's view names neither: its one line, and the button saying Join. */
	auto      *typed = view.pairing()->findChild<QLineEdit *>();
	QPushButton *use = nullptr;

	for (QPushButton *button : view.pairing()->findChildren<QPushButton *>()) {
		if (button->text() == QStringLiteral("Join")) {
			use = button;
		}
	}
	check(typed && use, "the first screen has a field for the code and Join beside it");
	if (!typed || !use) {
		return 1;
	}
	const QString visit_code = QStringLiteral("FZL1:ABCDEFGHIJKLMNOP");

	/* ---- a finger's tap on Join ---- */
	QTest::mouseClick(view.windowHandle(), Qt::LeftButton, {}, typed->mapTo(&view, typed->rect().center()));
	QTest::keyClicks(typed, visit_code);
	check(QApplication::focusWidget() == typed, "the code is typed in its field",
	      named(QApplication::focusWidget()));
	const QPoint at = use->mapTo(&view, use->rect().center());
	const QString tapped = focus_while<ncfg_another_host_dialog>(&view, [&]() {
		QTest::mousePress(view.windowHandle(), Qt::LeftButton, {}, at);
		QTest::qWait(90);
		QTest::mouseRelease(view.windowHandle(), Qt::LeftButton, {}, at);
		/* The page asks for the login once fuzznet's view has offered it the
		 * code, from the event loop. */
		QTest::qWait(1000);
	});
	check(tapped == QStringLiteral("login_name"),
	      "a tap on Join: the login has the focus in its name", tapped);
	check(QApplication::focusWidget() && QApplication::focusWidget()->isVisible() &&
	          QApplication::focusWidget()->window() == &view,
	      "  and cancelled, the first screen has it again", named(QApplication::focusWidget()));

	/* ---- Return in the code's field ---- */
	typed->setFocus();
	QTest::keyClicks(typed, visit_code);
	const QString returned = focus_while<ncfg_another_host_dialog>(&view, [&]() {
		QTest::keyClick(typed, Qt::Key_Return);
		QTest::qWait(1000);
	});
	check(returned == QStringLiteral("login_name"), "Return in the code's field: the same", returned);

	/* ---- a question that chose no field ---- */
	const QString asked = focus_while<QInputDialog>(&view, [&]() {
		bool ok = false;

		(void)ncfg_ask_text(&view, QStringLiteral("t"), QStringLiteral("a name"), QLineEdit::Normal,
		                    QString(), &ok);
	});
	check(!asked.isEmpty() && !asked.startsWith(QStringLiteral("(outside)")),
	      "a question of one line: the focus in it, not behind it", asked);

	fprintf(stderr, "%s\n", failures ? "visit_focus: FAILED" : "visit_focus: all checks passed");
	return failures ? 1 : 0;
}
