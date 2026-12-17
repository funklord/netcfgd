/*
 * choice_edit.cpp -- the box described in choice_edit.h.
 */
#include "choice_edit.h"

#include <QLineEdit>
#include <QLocale>

ncfg_choice_edit::ncfg_choice_edit(const QStringList &choices, QWidget *parent)
    : qtkit_combo_box(parent)
{
	setEditable(true);
	/* What is typed is the value; it is not added to the list. */
	setInsertPolicy(QComboBox::NoInsert);
	/* Nor finished for whoever types it: Qt's completion made "eth0" of a
	 * typed "eth", in the field and in what was saved. */
	setCompleter(nullptr);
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

ncfg_choice_edit *ncfg_country_choice(QWidget *parent)
{
	QStringList codes;

	for (int at = QLocale::AnyTerritory + 1; at <= QLocale::LastTerritory; at++) {
		const QString code = QLocale::territoryToCode(static_cast<QLocale::Territory>(at));

		if (code.size() == 2 && !codes.contains(code)) {
			codes << code;
		}
	}
	codes.sort();
	auto *box = new ncfg_choice_edit(codes, parent);
	box->lineEdit()->setMaxLength(2);
	return box;
}
