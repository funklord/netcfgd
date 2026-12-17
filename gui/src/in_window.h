/*
 * in_window.h -- dialogs, boxes and menus, inside the main window on a phone.
 *
 * Qt 6.12 on Android aborts a Widgets program that makes a second window
 * while an accessibility service runs (project.md 10.1068). TalkBack is one,
 * so every dialog here ended the app for somebody who has the screen read to
 * them. Making the window is what does it, so on Android none is made: a
 * dialog is a page over the whole main window, a menu and a drop-down list
 * are qtkit's sheet. On a desktop all of them are Qt's own, unchanged.
 *
 * So nothing in gui/src calls QDialog::exec(), open(), QMessageBox's or
 * QInputDialog's one-line questions, QMenu::exec() or `new QComboBox`:
 * tool/in_window_gate.py refuses them, and these are what to call.
 */
#ifndef NCFG_IN_WINDOW_H
#define NCFG_IN_WINDOW_H

#include <QInputDialog>
#include <QMessageBox>
#include <QString>

#include "qtkit/qtkit_sheet.h"

/* As QDialog::exec(). A dialog with no parent, or whose window is not up,
 * has nothing to be a page of and is a window as before. */
int ncfg_exec(QDialog *dialog);
/* As QDialog::open(): not waited for. */
void ncfg_open(QDialog *dialog);

/* As QMessageBox's question(), warning() and the rest. */
QMessageBox::StandardButton ncfg_box(QMessageBox::Icon icon, QWidget *parent, const QString &title,
                                     const QString &text,
                                     QMessageBox::StandardButtons buttons = QMessageBox::Ok,
                                     QMessageBox::StandardButton  usual = QMessageBox::NoButton);
/* As QMessageBox::about(): rich text, the program's own. */
void ncfg_about(QWidget *parent, const QString &title, const QString &text);
/* As QInputDialog::getText() and getItem(): null text where it was cancelled. */
QString ncfg_ask_text(QWidget *parent, const QString &title, const QString &label,
                      QLineEdit::EchoMode echo, const QString &text, bool *ok);
QString ncfg_ask_item(QWidget *parent, const QString &title, const QString &label,
                      const QStringList &items, int current, bool editable, bool *ok);

/* What Back closes: the last page or sheet opened, closed as by Cancel.
 * False where none is open. */
bool ncfg_close_in_window();

/*
 * The menus Qt opens by itself on a long press -- a field's Copy and Paste,
 * a label's Copy -- as sheets too. An application filter, for where
 * qtkit_in_window().
 */
class ncfg_in_window_menus : public QObject {
public:
	using QObject::QObject;

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;
};

#endif /* NCFG_IN_WINDOW_H */
