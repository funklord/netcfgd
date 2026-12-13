/*
 * copy_out.cpp -- a selected row of a table or a list can be copied.
 *
 * The holder, 2026-12-13: "many fields can be selected but not modified or
 * copied". Every view in the window is a QTableWidget or a QListWidget, and
 * Qt's own Ctrl+C copies the current cell alone, so the property is the
 * filter's, checked on both kinds: Ctrl+C on a selection puts all of it on the
 * clipboard, a row to a line and cells by tabs, and a key that is not copy is
 * left to the view. Without the filter the two-row case fails.
 */
#include "../src/item_copy.h"

#include <QApplication>
#include <QClipboard>
#include <QKeyEvent>
#include <QListWidget>
#include <QTableWidget>

#include <cstdio>

static int failures;

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;

	fprintf(stderr, "item_copy: %-58s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "    got:  %s\n    want: %s\n", qPrintable(got), qPrintable(want));
		failures++;
	}
}

static void press_copy(QWidget *view)
{
	QKeyEvent press(QEvent::KeyPress, Qt::Key_C, Qt::ControlModifier);
	QApplication::sendEvent(view, &press);
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	app.installEventFilter(new ncfg_item_copy(&app));

	QTableWidget table(3, 3);
	table.setSelectionBehavior(QAbstractItemView::SelectRows);
	table.setEditTriggers(QAbstractItemView::NoEditTriggers);
	for (int row = 0; row < 3; row++) {
		for (int column = 0; column < 3; column++) {
			table.setItem(row, column,
			    new QTableWidgetItem(QStringLiteral("r%1c%2").arg(row).arg(column)));
		}
	}
	table.show();

	QApplication::clipboard()->setText(QStringLiteral("before"));
	press_copy(&table);
	check(QApplication::clipboard()->text(), QStringLiteral("before"),
	    "nothing selected copies nothing");

	table.selectRow(2);
	table.selectionModel()->select(table.model()->index(0, 0),
	    QItemSelectionModel::Select | QItemSelectionModel::Rows);
	press_copy(&table);
	check(QApplication::clipboard()->text(), QStringLiteral("r0c0\tr0c1\tr0c2\nr2c0\tr2c1\tr2c2"),
	    "two rows of a table copy as two lines, in drawn order");

	QApplication::clipboard()->setText(QStringLiteral("kept"));
	QKeyEvent other(QEvent::KeyPress, Qt::Key_X, Qt::ControlModifier);
	QApplication::sendEvent(&table, &other);
	check(QApplication::clipboard()->text(), QStringLiteral("kept"),
	    "a key that is not copy is the view's");

	QListWidget list;
	list.addItems({ QStringLiteral("one"), QStringLiteral("two") });
	list.show();
	list.setCurrentRow(1);
	press_copy(&list);
	check(QApplication::clipboard()->text(), QStringLiteral("two"), "a list's selected line copies");

	fprintf(stderr, "item_copy: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
