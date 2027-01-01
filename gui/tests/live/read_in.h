/*
 * read_in.h -- wait until what a pane asked netcfgd for is drawn.
 *
 * Every pane reads off the window's thread (pane_read.h, 10.1110), so a probe that looked
 * right after `refresh()` or a click looked at the pane as it was before: five of them
 * failed from that commit on, and a check that something is absent passed without looking.
 */
#ifndef NCFG_TESTS_READ_IN_H
#define NCFG_TESTS_READ_IN_H

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QThreadPool>

/* Until no read is out: an answer can start the next, so once more after each. */
static inline void read_in(int milliseconds = 15000)
{
	QElapsedTimer clock;
	bool          quiet = false;

	clock.start();
	QCoreApplication::processEvents();
	while (!quiet && clock.elapsed() < milliseconds) {
		QThreadPool::globalInstance()->waitForDone(milliseconds);
		QCoreApplication::processEvents();
		quiet = QThreadPool::globalInstance()->activeThreadCount() == 0;
	}
}

#endif /* NCFG_TESTS_READ_IN_H */
