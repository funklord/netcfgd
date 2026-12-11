/*
 * settle_wait.h -- what the window shows while another host is waited for.
 *
 * A change sent to another host is kept once that host has heard from this
 * one after it (doc/decision/0343), which is a moment on a network that still
 * works and most of a minute on one the change cut. The request is made on
 * the window's own thread, so without this the window stood dead for that
 * minute with nothing to say why.
 *
 * Header-only for `hand_written.h`'s reason: every test that has a connection
 * lists its sources by hand.
 */
#ifndef NETCFGD_GUI_SETTLE_WAIT_H
#define NETCFGD_GUI_SETTLE_WAIT_H

#include <QApplication>
#include <QCoreApplication>
#include <QPointer>
#include <QProgressDialog>

extern "C" {
#include "ncfg_fuzznet.h"
}

inline void settle_wait(void *, unsigned seconds)
{
	static QPointer<QProgressDialog> shown;

	if (!qobject_cast<QApplication *>(QCoreApplication::instance())) {
		return;
	}
	if (seconds == NCFG_SETTLE_OVER) {
		delete shown.data();
		return;
	}
	if (seconds >= 2u && !shown) {
		shown = new QProgressDialog(QStringLiteral("The change is made, and the other host has "
		    "not been reached since.\n\nIf it stays out of reach, it puts back what it had by "
		    "itself, within a minute."), QString(), 0, 50, QApplication::activeWindow());
		shown->setObjectName(QStringLiteral("settle_wait"));
		shown->setWindowTitle(QStringLiteral("Waiting for the other host"));
		shown->setWindowModality(Qt::ApplicationModal);
		shown->setMinimumDuration(0);
		shown->setAutoClose(false);
		shown->show();
	}
	if (shown) {
		shown->setValue(int(qMin(seconds, 50u)));
	}
	/* Drawn, and not typed into: a second change sent from inside the first
	 * would be a second window over one that is still open. */
	QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
}

#endif
