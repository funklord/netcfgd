/*
 * choice_edit.h -- a value typed or chosen from what the machine has.
 *
 * Where a key names something that already exists -- an interface, a
 * stored secret -- a bare line asks a person to remember its spelling (the
 * holder, 2026-12-13: text fields where there should be drop-down lists).
 * This is an editable combo box offering those names, which still takes
 * what is typed: an interface pattern like `eth*`, a path, a name the next
 * save will make. It answers `text()`, `setText()` and a placeholder as the
 * line it replaces did, so a dialog changes the type and nothing else.
 */
#ifndef NCFG_CHOICE_EDIT_H
#define NCFG_CHOICE_EDIT_H

#include <QComboBox>
#include <QStringList>

#include "qtkit/qtkit_sheet.h"

class ncfg_choice_edit : public qtkit_combo_box {
public:
	ncfg_choice_edit(const QStringList &choices, QWidget *parent = nullptr);

	QString text() const;
	void    setText(const QString &text);
	void    setPlaceholderText(const QString &text);
};

/*
 * A country, as a regulatory domain takes one: the two-letter codes Qt's own
 * territory table holds (`QLocale::territoryToCode`), sorted, so the list is
 * the toolkit's and not one this project keeps. Two letters may still be
 * typed, and a blank follows the machine where the key allows that.
 */
ncfg_choice_edit *ncfg_country_choice(QWidget *parent);

#endif /* NCFG_CHOICE_EDIT_H */
