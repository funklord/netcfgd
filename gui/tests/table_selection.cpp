/*
 * table_selection.cpp -- does the selection stay on the item a person chose
 * when a table is refreshed? (10.802)
 *
 * The GUI walk found the selection moving to the next row after a delete
 * (10.778): Qt keeps the current row's number when the rows are replaced, so
 * the row below the deleted one became current, and every view's delete
 * button stayed live on an item nobody had chosen. And does one with no row
 * say why, once it has been read (10.1145)? Headless, no daemon: the
 * questions are properties of the table.
 */

#include "../src/table_view.h"

#include <QApplication>
#include <QLabel>
#include <QTableWidget>

#include <cstdio>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "table_selection: %-58s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static QList<QStringList> rows_of(const QStringList &names)
{
	QList<QStringList> rows;
	for (const QString &name : names) {
		rows << QStringList{ name, QStringLiteral("x") };
	}
	return rows;
}

int main(int argc, char **argv)
{
	QApplication application(argc, argv);
	ncfg_table_view view(QStringList{ QStringLiteral("name"), QStringLiteral("what") },
	    QStringLiteral("note"));
	QTableWidget *grid = view.findChild<QTableWidget *>();
	int changes = 0;
	QObject::connect(&view, &ncfg_table_view::selection_changed, [&changes]() { changes++; });

	view.show_rows(rows_of({ QStringLiteral("a"), QStringLiteral("b"), QStringLiteral("c") }));
	check(view.selected_row() < 0, "a fresh table has nothing chosen");

	grid->selectRow(1);
	check(view.selected_cell(0) == QStringLiteral("b"), "choosing b chooses b");

	/* b deleted: the refresh no longer has it. */
	changes = 0;
	view.show_rows(rows_of({ QStringLiteral("a"), QStringLiteral("c") }));
	check(view.selected_row() < 0, "once b is gone nothing is chosen, not c");
	check(changes > 0, "  and the views are told, so their buttons go off");

	/* A refresh that keeps the item keeps the choice, wherever it moved. */
	grid->selectRow(1);
	view.show_rows(rows_of({ QStringLiteral("0"), QStringLiteral("a"), QStringLiteral("c") }));
	check(view.selected_cell(0) == QStringLiteral("c"), "a refresh that keeps c keeps c chosen");

	/* Why it is empty (10.1145): said once rows are read and none came, not
	 * while it loads, nor over an error the note says. */
	view.show();
	ncfg_table_view empty(QStringList{ QStringLiteral("name") }, QStringLiteral("note"));
	empty.say_when_empty(QStringLiteral("No switch yet"));
	empty.show();
	QApplication::processEvents();
	const auto words = [&empty]() {
		const QLabel *said = empty.findChild<QLabel *>(QStringLiteral("qtkit_empty_words"));
		return said && said->isVisible() ? said->text() : QString();
	};
	check(words().isEmpty(), "an empty table says nothing before it is read");
	empty.show_rows({});
	QApplication::processEvents();
	check(words() == QStringLiteral("No switch yet"), "  read with no rows, it says why");
	empty.show_rows(rows_of({ QStringLiteral("a") }));
	QApplication::processEvents();
	check(words().isEmpty(), "  with a row, nothing");
	empty.show_error(QStringLiteral("refused"));
	QApplication::processEvents();
	check(words().isEmpty(), "  and over an error, nothing but the note");

	return failures ? 1 : 0;
}
