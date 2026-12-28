/*
 * phone_menu.cpp -- can a finger reach About on a phone? (10.1143)
 *
 * WHY THIS EXISTS
 *   On a phone the window showed no menu bar: Qt handed its native one to
 *   the activity, which had nowhere to show it, and the Menu key opened
 *   nothing. So Help -> About -- the version, who wrote it -- was out of
 *   reach there, found testing 0.98 on a hull phone. Here, as the app is on
 *   a phone -- a finger, menus as sheets, qtkit_start(), the mobile fit --
 *   the window shows no menu bar, its overflow button is on the screen and a
 *   finger's size, a tap on it opens the menu bar's menus as a sheet, a tap
 *   on About there shows the version and the copyright line, and the Menu
 *   key opens the same sheet. And a desktop's window keeps its menu bar and
 *   has no overflow button. The button once hung over the upper half of
 *   the configuration tabs' arrows, and a tap on them opened the menu
 *   (10.1145): the arrows are to be clear of it, a finger's size, and
 *   scroll the tabs.
 *
 *   No daemon and no fuzznetd: `XDG_RUNTIME_DIR` and `NCFG_RUN_DIR` name an
 *   empty directory, as about_menu.cpp has them. About changes nothing.
 *
 *   HOW IT STOPS: every wait is a bounded qWait, the About page is closed by
 *   a timer as soon as it shows, and a timer ends the program after 30
 *   seconds whatever happens.
 */

#include "../src/layout.h"
#include "../src/main_window.h"
#include "../src/ncfg_connection.h"

#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_style.h>

#include <QApplication>
#include <QFile>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QPointingDevice>
#include <QTabBar>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QToolButton>

#include <cstdio>
#include <cstdlib>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "phone_menu: %-64s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

/* `window` as a picture in $NCFG_TEST_SHOTS, where that names a directory:
 * for a person to look at, never compared. */
static void shoot(QWidget &window, const char *name)
{
	const QString dir = qEnvironmentVariable("NCFG_TEST_SHOTS");

	if (!dir.isEmpty()) {
		window.grab().save(dir + QLatin1Char('/') + QLatin1String(name) + QStringLiteral(".png"));
	}
}

static QPointingDevice *finger()
{
	static QPointingDevice *made = QTest::createTouchDevice();
	return made;
}

/* A finger's tap at `at` in `on`, and time after it for what it queued. */
static void tap(QWidget *on, const QPoint &at)
{
	QTest::qWait(QApplication::doubleClickInterval() + 100);
	QTest::touchEvent(on, finger()).press(1, at, on);
	QTest::qWait(60);
	QTest::touchEvent(on, finger()).release(1, at, on);
	QTest::qWait(300);
}

/* The open sheet's list, or null. */
static QListWidget *sheet_list()
{
	QWidget *sheet = qtkit_open_sheet();
	return sheet ? sheet->findChild<QListWidget *>(QStringLiteral("qtkit_sheet_list")) : nullptr;
}

static QListWidgetItem *row_saying(QListWidget *list, const QString &words)
{
	for (int at = 0; list && at < list->count(); at++) {
		if (list->item(at)->text().remove(QLatin1Char('&')).startsWith(words)) {
			return list->item(at);
		}
	}
	return nullptr;
}

static QString rows_of(QListWidget *list)
{
	QStringList rows;

	for (int at = 0; list && at < list->count(); at++) {
		rows << list->item(at)->text();
	}
	return rows.join(QStringLiteral(" | "));
}

int main(int argc, char **argv)
{
	if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
		qputenv("QT_QPA_PLATFORM", "offscreen");
	}
	QTemporaryDir empty;
	setenv("XDG_RUNTIME_DIR", qPrintable(empty.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(empty.path()), 1);
	setenv("XDG_DATA_HOME", qPrintable(empty.path()), 1);
	QApplication application(argc, argv);

	QTimer::singleShot(30000, &application, []() {
		fprintf(stderr, "phone_menu: FAILED, still waiting after 30 s\n");
		_Exit(1);
	});

	QFile version_file(QStringLiteral(NETCFGD_VERSION_FILE));
	check(version_file.open(QIODevice::ReadOnly), "VERSION is read", version_file.fileName());
	const QString version = QString::fromUtf8(version_file.readAll()).trimmed();

	/* ---- the desktop's window, first: its menu bar, and no overflow. */
	{
		ncfg_connection  connection;
		ncfg_main_window window(&connection);

		window.resize(900, 600);
		window.show();
		QTest::qWait(100);
		check(window.menuBar()->isVisible(), "a desktop's window shows its menu bar");
		check(!window.findChild<QToolButton *>(QStringLiteral("overflow")),
		      "  and has no overflow button");
	}

	/* ---- as main.cpp has it on a phone, before the first window. */
	qtkit_set_finger(1);
	qtkit_set_in_window(true);
	/* qtkit's style, which qtkit_follow_desktop() puts over the platform's:
	 * the touch sizes the mobile fit asks for are its (10.1149). */
	qtkit_style::install(application);
	qtkit_start(application);
	application.installEventFilter(new ncfg_mobile_fit(&application));

	ncfg_connection  connection;
	ncfg_main_window window(&connection);
	/* The hull phone's window, less Android's bars (phone_height.cpp). */
	window.resize(411, 659);
	window.show();
	QTest::qWait(200);



	check(!window.menuBar()->isVisible(), "the mobile layout shows no menu bar, as a phone has none");
	auto *more = window.findChild<QToolButton *>(QStringLiteral("overflow"));
	check(more != nullptr, "the window has an overflow button");
	if (!more) {
		fprintf(stderr, "phone_menu: FAILED\n");
		return 1;
	}
	const QRect on_screen(more->mapTo(&window, QPoint(0, 0)), more->size());
	check(more->isVisible() && window.rect().contains(on_screen), "  shown, and inside the window",
	      QStringLiteral("visible %1, at %2,%3 %4x%5 in %6x%7")
	          .arg(more->isVisible())
	          .arg(on_screen.x())
	          .arg(on_screen.y())
	          .arg(on_screen.width())
	          .arg(on_screen.height())
	          .arg(window.width())
	          .arg(window.height()));
	check(more->width() >= qtkit_style::k_target && more->height() >= qtkit_style::k_target,
	      "  a finger's size", QStringLiteral("%1x%2").arg(more->width()).arg(more->height()));
	check(!more->accessibleName().isEmpty(), "  with a name a screen reader can say");

	/* ---- the configuration's row of tabs, under it: its arrows a finger's too. */
	QTabBar *row = nullptr;
	for (QTabBar *bar : window.findChildren<QTabBar *>()) {
		for (int at = 0; at < bar->count(); at++) {
			if (bar->tabText(at) == QStringLiteral("global")) {
				row = bar;
			}
		}
	}
	check(row != nullptr, "the configuration has its row of tabs");
	if (row) {
		auto *tabs = qobject_cast<QTabWidget *>(row->parentWidget());
		auto *outer = tabs ? qobject_cast<QTabWidget *>(tabs->parentWidget()->parentWidget()) : nullptr;
		if (outer) {
			outer->setCurrentWidget(tabs);
		}
		QTest::qWait(200);
		shoot(window, "tab_row");
		auto *right = row->findChild<QToolButton *>(QStringLiteral("ScrollRightButton"));
		auto *left = row->findChild<QToolButton *>(QStringLiteral("ScrollLeftButton"));
		check(right && left && right->isVisible() && left->isVisible(),
		      "  too long for the phone, so it has its arrows");
		for (QToolButton *arrow : { left, right }) {
			if (!arrow || !arrow->isVisible()) {
				continue;
			}
			const QRect at(arrow->mapTo(&window, QPoint(0, 0)), arrow->size());
			const QString where = QStringLiteral("arrow at %1,%2 %3x%4, the overflow button at %5,%6 %7x%8")
			                          .arg(at.x()).arg(at.y()).arg(at.width()).arg(at.height())
			                          .arg(on_screen.x()).arg(on_screen.y())
			                          .arg(on_screen.width()).arg(on_screen.height());
			check(!at.intersects(on_screen), arrow == left ? "  the left arrow is not under the overflow button"
			                                               : "  the right arrow is not under the overflow button",
			      where);
			check(window.childAt(at.center()) == arrow, "    and a tap on its middle reaches it", where);
			check(at.width() >= qtkit_style::k_target && at.height() >= qtkit_style::k_target,
			      "    a finger's size", where);
		}
		if (right && left && right->isVisible()) {
			const int before = row->tabRect(0).x();
			tap(right, right->rect().center());
			QTest::qWait(300);
			const int after = row->tabRect(0).x();
			check(after < before, "  a finger's tap on the right arrow scrolls the tabs",
			      QStringLiteral("the first tab from %1 to %2; open sheet: %3")
			          .arg(before).arg(after).arg(qtkit_open_sheet() != nullptr));
			check(!qtkit_open_sheet(), "    and opens no menu");
			if (QWidget *sheet = qtkit_open_sheet()) {
				sheet->close();
				QTest::qWait(100);
			}
			tap(left, left->rect().center());
			QTest::qWait(300);
			check(row->tabRect(0).x() > after && !qtkit_open_sheet(), "  and one on the left arrow back",
			      QStringLiteral("the first tab at %1, %2 before; open sheet: %3")
			          .arg(row->tabRect(0).x()).arg(after).arg(qtkit_open_sheet() != nullptr));
			if (QWidget *sheet = qtkit_open_sheet()) {
				sheet->close();
				QTest::qWait(100);
			}
		}
	}

	/* ---- a tap on it: the menu bar's menus, as a sheet. */
	tap(more, more->rect().center());
	QListWidget     *list = sheet_list();
	QListWidgetItem *about = row_saying(list, QStringLiteral("About"));
	check(list != nullptr, "tapped, it opens a sheet");
	check(about != nullptr, "  with About in it", rows_of(list));

	QString shown;
	if (about) {
		/* About is a page over the window on a phone, read and closed as it shows. */
		QTimer reader;
		QObject::connect(&reader, &QTimer::timeout, [&]() {
			QList<QMessageBox *> boxes = window.findChildren<QMessageBox *>();
			for (QWidget *top : QApplication::topLevelWidgets()) {
				if (auto *box = qobject_cast<QMessageBox *>(top)) {
					boxes << box;
				}
			}
			for (QMessageBox *box : boxes) {
				if (box->isVisible()) {
					shown = box->text();
					box->accept();
					reader.stop();
				}
			}
		});
		reader.start(50);
		tap(list->viewport(), list->visualItemRect(about).center());
		for (int waited = 0; shown.isEmpty() && waited < 3000; waited += 100) {
			QTest::qWait(100);
		}
		reader.stop();
	}
	check(!version.isEmpty() && shown.contains(version), "  a tap on About shows the version",
	      QStringLiteral("\"%1\" in: %2").arg(version, shown));
	check(shown.contains(QStringLiteral("Copyright (C) 2026 Nabeel Sowan")),
	      "  and the copyright line", shown);
	QTest::qWait(200);
	check(!qtkit_open_sheet(), "  and nothing is left open over the window");

	/* ---- the Menu key: the same sheet. */
	QTest::keyClick(&window, Qt::Key_Menu);
	QTest::qWait(200);
	list = sheet_list();
	check(row_saying(list, QStringLiteral("About")) != nullptr, "the Menu key opens it too",
	      rows_of(list));
	if (QWidget *sheet = qtkit_open_sheet()) {
		sheet->close();
		QTest::qWait(100);
	}

	fprintf(stderr, "phone_menu: %s\n", failures ? "FAILED" : "all passed");
	return failures ? 1 : 0;
}
