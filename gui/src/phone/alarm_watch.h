/*
 * alarm_watch.h -- the estate's alarms said by the phone, open or shut
 * (project.md 10.1169).
 */

#ifndef NCFG_ALARM_WATCH_H
#define NCFG_ALARM_WATCH_H

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QString>

class qtkit_notifier;

class ncfg_alarm_watch : public QObject {
	Q_OBJECT

public:
	/* Of the node at `socket`, with what was told kept under `base`. */
	ncfg_alarm_watch(const QString &socket, const QString &base, qtkit_notifier *notifier,
	                 QObject *parent = nullptr);

	/* Ask the node, off this thread, and say what is new. */
	void look();

signals:
	/* A look is over; `whole` where the node gave every alarm it has. */
	void looked(bool whole);

private:
	struct named {
		QString host;
		QString name;
	};
	void answered(const QList<QByteArray> &pages, const QList<named> &names, bool whole);

	QByteArray      socket;
	QString         book;
	qtkit_notifier *notifier;
	bool            asking = false;
};

#ifdef Q_OS_ANDROID
/* The app is open: tell while it is, and have Android run the job while it is not. */
void ncfg_alarm_watch_open(const QString &socket, const QString &base, QObject *owner);

/* Whether these are the job's arguments, and the job. */
bool ncfg_alarm_job_wanted(int argc, char **argv);
int  ncfg_alarm_job(int argc, char **argv);
#endif

#endif
