/*
 * one_back.cpp -- the filter described in one_back.h.
 */
#include "one_back.h"

#include <QApplication>
#include <QKeyEvent>
#include <QWidget>

ncfg_one_back::ncfg_one_back(QObject *parent)
    : QObject(parent)
{
}

bool ncfg_one_back::eventFilter(QObject *watched, QEvent *event)
{
	if (event->type() != QEvent::KeyPress && event->type() != QEvent::KeyRelease) {
		return false;
	}
	const auto *key = static_cast<QKeyEvent *>(event);
	/* Asked of the window the platform sends to, once, and not again of each
	 * widget the same event goes on to. */
	if (key->key() != Qt::Key_Back || !watched->isWindowType() || key->isAutoRepeat()) {
		return false;
	}
	/*
	 * **Qt leaves the window at a release neither it nor the last press of
	 * which was accepted**, and an event that is merely dropped counts as
	 * accepted. So with nothing open the copied press is dropped as ignored,
	 * or Back would do nothing at all, and the copied release as accepted.
	 *
	 * **What is open is closed here**, and that press accepted whole: left to
	 * the dialog, the rest of the same press found the window behind it, and
	 * one Back left the program with the copy dropped or not. Both measured.
	 */
	if (event->type() == QEvent::KeyPress) {
		/* Within a third of a second, so that a release which never came does
		 * not take the next Back for a copy. */
		if (held && key->timestamp() - pressed < 333) {
			copied = true;
			event->setAccepted(closed);
			return true;
		}
		held = true;
		copied = false;
		closed = false;
		pressed = key->timestamp();
		QWidget *open = QApplication::activePopupWidget();
		if (!open) {
			open = QApplication::activeModalWidget();
		}
		if (open) {
			closed = true;
			open->close();
			event->accept();
		}
		return closed;
	}
	if (closed || (!held && copied)) {
		/* The press that closed something is over at its last release. */
		if (!held || !copied) {
			closed = false;
		}
		copied = copied && held;
		held = false;
		event->accept();
		return true;
	}
	held = false;
	return false;
}
