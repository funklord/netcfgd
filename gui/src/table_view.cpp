/*
 * table_view.cpp -- the shared table described in table_view.h.
 */
#include "table_view.h"

#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>

#include <QEvent>
#include <QHeaderView>
#include <QLabel>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QVBoxLayout>

ncfg_table_view::ncfg_table_view(const QStringList &columns, const QString &object,
    QWidget *parent)
    : QWidget(parent)
{
	auto *layout = new QVBoxLayout(this);

	table = new QTableWidget(0, columns.size(), this);
	table->setHorizontalHeaderLabels(columns);
	table->verticalHeader()->setVisible(false);
	table->setSelectionBehavior(QAbstractItemView::SelectRows);
	/* Read-only, and that is a statement rather than a shortcut: nothing is
	 * changed by typing into an observation. What this program can change it
	 * changes through plan and apply, where the operator sees the whole change
	 * before any of it happens. */
	table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	table->horizontalHeader()->setStretchLastSection(true);
	layout->addWidget(table);

	/* A row that becomes rows where one will not fit: the firewall's eight
	 * buttons in one row made every page of the window at least 737 pixels
	 * wide, half as wide again as a phone (10.990). */
	controls_row = new qtkit_flow_layout(nullptr, 0);
	layout->addLayout(controls_row);

	note = new QLabel(this);
	note->setObjectName(object);
	note->setWordWrap(true);
	layout->addWidget(note);

	connect(table, &QTableWidget::itemSelectionChanged, this,
	    &ncfg_table_view::selection_changed);
	connect(table, &QTableWidget::doubleClicked, this, &ncfg_table_view::activated);
}

void ncfg_table_view::set_cell_tip(int row, int column, const QString &text)
{
	if (QTableWidgetItem *item = table->item(row, column)) {
		item->setToolTip(text);
	}
}

void ncfg_table_view::show_rows(const QList<QStringList> &rows)
{
	const int columns = table->columnCount();
	/*
	 * **The selection follows the item, not the index** (10.802). Qt keeps the
	 * current row's number when the rows are replaced, so after a delete the
	 * row below the deleted one became current -- and every button that asks
	 * `selected_row()` stayed live on an item nobody chose, one press from
	 * deleting it too. The item is found again by its first column; one that
	 * is gone leaves nothing selected.
	 */
	const QString kept = table->currentRow() >= 0 && table->selectionModel() &&
	                             table->selectionModel()->hasSelection()
	                         ? selected_cell(0)
	                         : QString();
	int found = -1;

	/* What went wrong last time is no longer so: the line outlived the failure
	 * and stood under another host's links. */
	if (note_is_error) {
		set_note(QString());
	}
	{
		const QSignalBlocker quiet(table);
		table->setRowCount(rows.size());
		for (int row = 0; row < rows.size(); row++) {
			const QStringList &cells = rows.at(row);
			for (int column = 0; column < columns; column++) {
				table->setItem(row, column, new QTableWidgetItem(cells.value(column)));
			}
			if (found < 0 && !kept.isEmpty() && cells.value(0) == kept) {
				found = row;
			}
		}
		table->clearSelection();
		if (found >= 0) {
			table->setCurrentCell(found, 0);
			table->selectRow(found);
		} else {
			table->setCurrentCell(-1, -1);
		}
	}
	table->resizeColumnsToContents();
	table->horizontalHeader()->setStretchLastSection(true);
	if (!empty_words.isEmpty()) {
		qtkit_say_when_empty(table, empty_words);
	}
	emit selection_changed();
}

void ncfg_table_view::say_when_empty(const QString &words)
{
	empty_words = words;
}

void ncfg_table_view::show_error(const QString &error)
{
	table->setRowCount(0);
	note->setText(error);
	note_is_error = true;
	if (!empty_words.isEmpty()) {
		qtkit_say_when_empty(table, QString());
	}
}

void ncfg_table_view::set_note(const QString &text)
{
	note->setText(text);
	note_is_error = false;
}

void ncfg_table_view::show_at_least(int rows)
{
	least_rows = rows;
	table->installEventFilter(this);
	hold_least_rows();
}

/* Again as the table is polished, since a row's height is the style's and
 * the compact one (compact.h) sets it only then. */
bool ncfg_table_view::eventFilter(QObject *watched, QEvent *event)
{
	if (watched == table && event->type() == QEvent::Polish) {
		hold_least_rows();
	}
	return QWidget::eventFilter(watched, event);
}

void ncfg_table_view::hold_least_rows()
{
	table->setMinimumHeight(table->horizontalHeader()->sizeHint().height() +
	                        least_rows * table->verticalHeader()->defaultSectionSize() +
	                        2 * table->frameWidth());
}

void ncfg_table_view::add_control(QWidget *control)
{
	/* Left, in the order added: the flow leaves what is spare at the end. */
	controls_row->addWidget(control);
}

int ncfg_table_view::selected_row() const
{
	return table->currentRow();
}

QString ncfg_table_view::selected_cell(int column) const
{
	const int row = table->currentRow();
	if (row < 0) {
		return QString();
	}
	const QTableWidgetItem *item = table->item(row, column);
	return item ? item->text() : QString();
}
