/*
 * item_copy.h -- Ctrl+C and a Copy menu on every table and list.
 *
 * A QTableWidget, a QTreeWidget and a QListWidget select whole rows, and
 * Qt's Ctrl+C on one copies the current cell alone, with no menu offering
 * even that (measured: a probe without this filter copied one cell of two
 * selected rows). Every view here is one -- the plan, the journal, the
 * leases, the stations, the firewall's rules -- so a person who selected a
 * row could not take it anywhere, and one who right-clicked got nothing (the
 * holder, 2026-12-13: "many fields can be selected but not modified or
 * copied").
 *
 * One filter on the application rather than a call per view, so a view added
 * later copies without anybody remembering to ask. It answers the copy key
 * pressed in an item view, and a right click on one whose context menu nobody
 * else has claimed (`Qt::DefaultContextMenu`): the selected cells, a row to
 * a line and the cells of a row joined by tabs, which is what a spreadsheet
 * and a terminal both take. A cell editor that has focus answers its own copy.
 */
#ifndef NCFG_ITEM_COPY_H
#define NCFG_ITEM_COPY_H

#include <QObject>
#include <QString>

class QAbstractItemView;

class ncfg_item_copy : public QObject {
	Q_OBJECT

public:
	explicit ncfg_item_copy(QObject *parent = nullptr);

	/* The selected cells of `view` as text: rows by newlines, cells by tabs,
	 * in the order the rows and columns are drawn. Empty where none is. */
	static QString selection_text(const QAbstractItemView *view);

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;
};

#endif /* NCFG_ITEM_COPY_H */
