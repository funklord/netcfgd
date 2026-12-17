/*
 * item_copy.cpp -- the filter described in item_copy.h.
 */
#include "item_copy.h"
#include "in_window.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QKeyEvent>
#include <QMap>
#include <QMenu>

ncfg_item_copy::ncfg_item_copy(QObject *parent) : QObject(parent)
{
}

QString ncfg_item_copy::selection_text(const QAbstractItemView *view)
{
	if (!view || !view->selectionModel()) {
		return QString();
	}
	/* By row, then by column, as drawn: the selection model lists indexes in
	 * the order they were selected. */
	QMap<int, QMap<int, QString>> cells;
	for (const QModelIndex &index : view->selectionModel()->selectedIndexes()) {
		cells[index.row()][index.column()] = index.data(Qt::DisplayRole).toString();
	}
	QStringList lines;
	for (const QMap<int, QString> &row : cells) {
		lines << QStringList(row.values()).join(QLatin1Char('\t'));
	}
	return lines.join(QLatin1Char('\n'));
}

/* The item view `watched` is, or whose viewport it is; NULL for neither. */
static QAbstractItemView *view_of(QObject *watched)
{
	if (auto *view = qobject_cast<QAbstractItemView *>(watched)) {
		return view;
	}
	if (auto *viewport = qobject_cast<QWidget *>(watched)) {
		auto *view = qobject_cast<QAbstractItemView *>(viewport->parentWidget());
		if (view && view->viewport() == viewport) {
			return view;
		}
	}
	return nullptr;
}

bool ncfg_item_copy::eventFilter(QObject *watched, QEvent *event)
{
	if (event->type() == QEvent::KeyPress) {
		auto *key = static_cast<QKeyEvent *>(event);
		QAbstractItemView *view = view_of(watched);

		if (view && key->matches(QKeySequence::Copy)) {
			const QString text = selection_text(view);
			if (!text.isEmpty()) {
				QApplication::clipboard()->setText(text);
				return true;
			}
		}
		return false;
	}
	if (event->type() == QEvent::ContextMenu) {
		QAbstractItemView *view = view_of(watched);

		/* Only where nobody else answers a right click. */
		if (!view || view->contextMenuPolicy() != Qt::DefaultContextMenu ||
		    watched != view->viewport()) {
			return false;
		}
		const QString text = selection_text(view);
		QMenu         menu(view);
		QAction      *copy = menu.addAction(QStringLiteral("&Copy"));
		copy->setShortcut(QKeySequence::Copy);
		copy->setEnabled(!text.isEmpty());
		if (qtkit_exec_menu(&menu, view, static_cast<QContextMenuEvent *>(event)->globalPos()) ==
		    copy) {
			QApplication::clipboard()->setText(text);
		}
		return true;
	}
	return false;
}
