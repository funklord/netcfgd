/*
 * choice_edit.cpp -- the box described in choice_edit.h.
 */
#include "choice_edit.h"

#include <QLineEdit>

ncfg_choice_edit::ncfg_choice_edit(const QStringList &choices, QWidget *parent)
    : QComboBox(parent)
{
	setEditable(true);
	/* What is typed is the value; it is not added to the list. */
	setInsertPolicy(QComboBox::NoInsert);
	addItem(QString());
	addItems(choices);
	setCurrentIndex(0);
}

QString ncfg_choice_edit::text() const
{
	return currentText();
}

void ncfg_choice_edit::setText(const QString &text)
{
	setEditText(text);
}

void ncfg_choice_edit::setPlaceholderText(const QString &text)
{
	lineEdit()->setPlaceholderText(text);
}
