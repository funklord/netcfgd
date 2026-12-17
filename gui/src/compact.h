/*
 * compact.h -- windows as compact as the desktop's own programs
 * (project.md 10.1067).
 *
 * Qt puts nine pixels round every layout and six between what is in it, met
 * again in each page inside a page, and gives a table row 30 pixels for a line
 * of text that needs 19. Beside a TDE program that is a window twice as tall
 * for the same rows. After qtview's `app/compact.cpp`, until qtkit has one.
 */
#ifndef NCFG_GUI_COMPACT_H
#define NCFG_GUI_COMPACT_H

class QApplication;

/*
 * Four pixels round a layout and between its parts, and every table's rows as
 * tall as their text, in every window opened from here on. Before the first
 * widget is made.
 *
 * **Not where there is a finger**: a row is what a finger has to hit, so a
 * touchscreen, and Android, keep Qt's. Asked of the device and not of the
 * mobile layout, which a person may choose for a narrow window.
 */
void ncfg_compact(QApplication &application);

#endif
