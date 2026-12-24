/*
 * choice_edit.h -- a country, typed or chosen.
 *
 * The box for a value typed or chosen from what the machine has is qtkit's
 * qtkit_choice_edit (qtkit_field.h), which took netcfgd's ncfg_choice_edit:
 * an editable combo box offering names, that still takes what is typed and
 * answers `text()`, `setText()` and a placeholder as the line it replaced.
 */
#ifndef NCFG_CHOICE_EDIT_H
#define NCFG_CHOICE_EDIT_H

#include "qtkit/qtkit_field.h"

/*
 * A country, as a regulatory domain takes one: the two-letter codes Qt's own
 * territory table holds (`QLocale::territoryToCode`), sorted, so the list is
 * the toolkit's and not one this project keeps. Two letters may still be
 * typed, and a blank follows the machine where the key allows that.
 */
qtkit_choice_edit *ncfg_country_choice(QWidget *parent);

#endif /* NCFG_CHOICE_EDIT_H */
