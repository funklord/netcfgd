/*
 * finger_sheet.cpp -- does a finger's tap in a sheet act once? (10.1140)
 *
 * WHY THIS EXISTS
 *   On a phone a menu and a drop-down list are sheets at the bottom of the
 *   window, each a list that a screen reader may choose in as well
 *   (qtkit_choose_by_screen_reader). qtkit 52cc439 gave a list its press as
 *   the finger lifts, with no button down by then, and the reader's choice
 *   was told from a finger's by that button: so a tap was a click and a
 *   reader's choice, and acted twice. In a menu's sheet the second time
 *   read an action whose menu was gone, and on Android a program ended
 *   (qtkit 2a46540). Here, as the app is on a phone -- a finger,
 *   qtkit_start(), the whole window -- a field's menu pastes once, and the
 *   machine box is chosen from once.
 *
 *   No daemon and no fuzznetd: `XDG_RUNTIME_DIR` and `NCFG_RUN_DIR` name an
 *   empty directory, as node_menu.cpp has them.
 *
 *   HOW IT STOPS: every wait is a bounded qWait, and a timer ends the
 *   program after 30 seconds whatever happens.
 */

#include "../src/main_window.h"
#include "../src/ncfg_connection.h"

#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_style.h>

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPointingDevice>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

#include <cstdio>
#include <cstdlib>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "finger_sheet: %-62s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

static QPointingDevice *finger()
{
	static QPointingDevice *made = QTest::createTouchDevice();
	return made;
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

/* A finger's tap on `row`, apart from any before it, and time after it for
 * what the tap queued -- a reader's choice was queued -- to have run. */
static void tap(QListWidget *list, QListWidgetItem *row)
{
	QWidget     *on = list->viewport();
	const QPoint at = list->visualItemRect(row).center();

	QTest::qWait(QApplication::doubleClickInterval() + 100);
	QTest::touchEvent(on, finger()).press(1, at, on);
	QTest::qWait(60);
	QTest::touchEvent(on, finger()).release(1, at, on);
	QTest::qWait(300);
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
		fprintf(stderr, "finger_sheet: FAILED, still waiting after 30 s\n");
		_Exit(1);
	});
	/* As main.cpp has it on a phone, before the first window. */
	qtkit_set_finger(1);
	qtkit_set_in_window(true);
	qtkit_start(application);

	/* On another node, so the machine box has a row to choose. */
	const QString key = QStringLiteral(
	    "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef");
	ncfg_connection connection;
	QString         error;
	check(connection.open_at(key, &error), "a connection opens on another node", error);
	ncfg_main_window window(&connection);
	window.resize(411, 659);
	window.show();
	QTest::qWait(200);

	/* ---- a field's menu: Paste, by a finger, pastes once. The DNS tab's
	 * servers, as a person would paste a server's address in. */
	QLineEdit *field = window.findChild<QLineEdit *>(QStringLiteral("dns_servers"));
	/* Its page brought forward, tab by tab. */
	for (QWidget *page = field; page && page != &window; page = page->parentWidget()) {
		auto *stack = qobject_cast<QStackedWidget *>(page->parentWidget());
		auto *tabs = stack ? qobject_cast<QTabWidget *>(stack->parentWidget()) : nullptr;
		if (tabs) {
			tabs->setCurrentWidget(page);
		}
	}
	QTest::qWait(100);
	check(field && field->isVisible() && field->isEnabled(), "the DNS tab shows its servers' field",
	      field ? QStringLiteral("visible %1, enabled %2").arg(field->isVisible()).arg(field->isEnabled())
	            : QStringLiteral("none"));
	if (field && field->isVisible() && field->isEnabled()) {
		QApplication::clipboard()->setText(QStringLiteral("pasted"));
		field->clear();
		field->setFocus();
		const QPoint inside = field->rect().center();
		/* What a finger held on it gives (qtkit_menu_on_hold). */
		QContextMenuEvent hold(QContextMenuEvent::Mouse, inside, field->mapToGlobal(inside));
		QApplication::sendEvent(field, &hold);
		QTest::qWait(100);
		QListWidget     *list = sheet_list();
		QListWidgetItem *paste = row_saying(list, QStringLiteral("Paste"));
		check(paste != nullptr, "held, the field's menu is a sheet with Paste in it");
		int pastes = 0;
		for (QMenu *menu : field->findChildren<QMenu *>()) {
			for (QAction *action : menu->actions()) {
				if (action->text().remove(QLatin1Char('&')).startsWith(QStringLiteral("Paste"))) {
					QObject::connect(action, &QAction::triggered, [&pastes]() { pastes++; });
				}
			}
		}
		if (paste) {
			tap(list, paste);
			check(pastes == 1, "  a tap on Paste pastes once",
			      QStringLiteral("%1 times, the field says \"%2\"").arg(pastes).arg(field->text()));
			check(field->text() == QStringLiteral("pasted"), "  and the field holds it once", field->text());
			check(!qtkit_open_sheet(), "  and the sheet is closed");
		}
	}

	/* ---- the machine box: a row tapped is chosen once. */
	QComboBox *nodes = window.findChild<QComboBox *>(QStringLiteral("hosts"));
	check(nodes && nodes->count() > 0, "the machine box has rows");
	if (nodes && nodes->count() > 0) {
		int chosen = 0;
		QObject::connect(nodes, QOverload<int>::of(&QComboBox::activated), [&chosen]() { chosen++; });
		nodes->showPopup();
		QTest::qWait(100);
		QListWidget *list = sheet_list();
		check(list && list->count() == nodes->count(), "opened, the machine box is a sheet of its rows");
		if (list && list->count() > 0) {
			tap(list, list->item(nodes->currentIndex() >= 0 ? nodes->currentIndex() : 0));
			check(chosen == 1, "  a tap on its row chooses it once", QStringLiteral("%1 times").arg(chosen));
			check(!qtkit_open_sheet(), "  and the sheet is closed");
		}
	}

	return failures ? 1 : 0;
}
