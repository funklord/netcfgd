/*
 * alarm_book.h -- which of the estate's alarms this phone has told its person
 * of (project.md 10.1169).
 *
 * Kept in a file, because two processes tell: the app while it is open, and the
 * job Android runs while it is not. Each reads it anew, so what one has said the
 * other does not say again.
 */

#ifndef NCFG_ALARM_BOOK_H
#define NCFG_ALARM_BOOK_H

#include <QByteArray>
#include <QList>
#include <QString>

struct ncfg_alarm_news {
	/* The alarm, HOST,SUBJECT: what its notification is known by. */
	QString key;
	QString host; /* 16 hex digits of the machine's key */
	QString subject;
	QString text;
	bool    critical = false;
	/* Or it is over, or somebody has marked it seen: its notification goes. */
	bool    over = false;
};

/*
 * What `pages`, the node's answers to `list alarm`, say that `path` does not hold
 * yet, and the file brought up to date. Of errors and criticals nobody has seen,
 * as the tray's (10.1028). The first time, with no file, nothing is news: an old
 * alarm is the machine list's to show. `whole` is that every page came; where one
 * did not, no alarm is taken to be over.
 */
QList<ncfg_alarm_news> ncfg_alarm_book(const QString &path, const QList<QByteArray> &pages, bool whole);

#endif
