/*
 * finger_list.cpp -- does a finger scroll a long table without choosing its
 * rows, and does a tap still choose one? (10.1135)
 *
 * The holder on a phone, 2026-12-25: lists "often keep selecting instead of
 * scrolling". Every view's buttons go by what its table has chosen
 * (ncfg_table_view::selection_changed), so a row chosen by a finger that
 * meant to scroll left Edit, Forget or Delete live on whatever row it
 * passed. As the app on a phone: a finger, and qtkit's mends by
 * qtkit_start(). Headless, no daemon.
 */

#include "../src/table_view.h"

#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_style.h>

#include <QApplication>
#include <QPointingDevice>
#include <QScrollBar>
#include <QScroller>
#include <QTableWidget>
#include <QTest>

#include <cstdio>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "finger_list: %-62s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static QPointingDevice *finger()
{
	static QPointingDevice *made = QTest::createTouchDevice();
	return made;
}

/* Through the points of `way`, 16 ms to each, apart from any tap before. */
static void draw(QWidget *on, const QList<QPoint> &way)
{
	QTest::qWait(QApplication::doubleClickInterval() + 100);
	QTest::touchEvent(on, finger()).press(1, way.first(), on);
	QTest::qWait(16);
	for (const QPoint &at : way.mid(1)) {
		QTest::touchEvent(on, finger()).move(1, at, on);
		QTest::qWait(16);
	}
	QTest::touchEvent(on, finger()).release(1, way.last(), on);
	QTest::qWait(16);
}

static QList<QPoint> line(QPoint from, QPoint to, int steps)
{
	QList<QPoint> way;
	for (int i = 0; i <= steps; i++) {
		way << from + (to - from) * i / steps;
	}
	return way;
}

/* Back at the top with nothing chosen, and the table at rest. */
static void again(QTableWidget *grid, int *changes)
{
	QScroller::scroller(grid->viewport())->stop();
	grid->clearSelection();
	grid->setCurrentCell(-1, -1);
	grid->scrollToTop();
	QTest::qWait(50);
	*changes = 0;
}

int main(int argc, char **argv)
{
	if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
		qputenv("QT_QPA_PLATFORM", "offscreen");
	}
	QApplication application(argc, argv);

	qtkit_set_finger(1);
	qtkit_start(application);

	ncfg_table_view view(QStringList{ QStringLiteral("name"), QStringLiteral("what") },
	    QStringLiteral("note"));
	QList<QStringList> rows;
	for (int i = 0; i < 200; i++) {
		rows << QStringList{ QStringLiteral("row %1").arg(i), QStringLiteral("x") };
	}
	view.show_rows(rows);
	view.resize(360, 600);
	view.show();
	QTest::qWait(100);

	QTableWidget *grid = view.findChild<QTableWidget *>();
	QWidget      *on = grid->viewport();
	int           changes = 0;
	int           opened = 0;
	QObject::connect(&view, &ncfg_table_view::selection_changed, [&changes]() { changes++; });
	QObject::connect(&view, &ncfg_table_view::activated, [&opened]() { opened++; });
	const int bottom = on->height() - 20;

	again(grid, &changes);
	draw(on, line(QPoint(150, bottom), QPoint(150, bottom - 300), 12));
	check(grid->verticalScrollBar()->value() > 100, "a swipe up the table scrolls it");
	check(changes == 0 && view.selected_row() < 0, "  and chooses no row on the way");

	/* A thumb's arc: sideways at first, and then up. Before qtkit 52cc439 the
	 * table kept such a finger and chose rows with it. */
	again(grid, &changes);
	draw(on, line(QPoint(100, bottom), QPoint(140, bottom - 15), 5) +
	             line(QPoint(140, bottom - 25), QPoint(150, bottom - 300), 12));
	check(grid->verticalScrollBar()->value() > 60, "a swipe that went sideways first scrolls it");
	check(changes == 0 && view.selected_row() < 0, "  and chooses no row on the way");

	/* A tap: the row is chosen as the finger lifts, and the buttons with it. */
	again(grid, &changes);
	QTest::qWait(QApplication::doubleClickInterval() + 100);
	QTest::touchEvent(on, finger()).press(1, QPoint(60, 100), on);
	QTest::qWait(60);
	QTest::touchEvent(on, finger()).release(1, QPoint(60, 100), on);
	QTest::qWait(30);
	check(changes > 0 && view.selected_row() >= 0, "a tap chooses the row under it");
	check(opened == 0, "  and opens nothing");
	QTest::qWait(30);
	QTest::touchEvent(on, finger()).press(1, QPoint(60, 100), on);
	QTest::qWait(30);
	QTest::touchEvent(on, finger()).release(1, QPoint(60, 100), on);
	QTest::qWait(30);
	check(opened == 1, "a second tap at once opens it, as a double click");

	return failures ? 1 : 0;
}
