/*
 * choice_edit.cpp -- the country described in choice_edit.h.
 */
#include "choice_edit.h"

#include <QLineEdit>
#include <QLocale>

qtkit_choice_edit *ncfg_country_choice(QWidget *parent)
{
	QStringList codes;

	for (int at = QLocale::AnyTerritory + 1; at <= QLocale::LastTerritory; at++) {
		const QString code = QLocale::territoryToCode(static_cast<QLocale::Territory>(at));

		if (code.size() == 2 && !codes.contains(code)) {
			codes << code;
		}
	}
	codes.sort();
	auto *box = new qtkit_choice_edit(codes, parent);
	box->lineEdit()->setMaxLength(2);
	return box;
}
