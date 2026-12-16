/*
 * visit_login.h -- this person logged in at somebody else's machine, for as long
 * as this object lives (project.md 10.1049).
 *
 * A visit is kept by the person's own host and ends with it (fuzznet sec 1835), so
 * a desktop holds that host up for it, starting it where there was none, and a
 * phone has it as the app's child. Deleted, it says goodbye: cut off, the other
 * machine goes on having them in for a quarter of an hour.
 *
 * Nothing here waits on the window's thread for the other machine, which may be
 * off; only this person's own host is asked there.
 */
#ifndef NCFG_VISIT_LOGIN_H
#define NCFG_VISIT_LOGIN_H

#include <QList>
#include <QObject>
#include <QString>

#include <functional>

extern "C" {
#include "ncfg_fuzznet.h"
}

class QTimer;

class ncfg_visit_login : public QObject {
	Q_OBJECT

public:
	explicit ncfg_visit_login(QObject *parent = nullptr);
	~ncfg_visit_login() override;

	/* Log in at `where`, a code or the key of a machine from before, as `name`
	 * with `password`, or by this person's own key where `name` is empty. `in` or
	 * `failed` follows, within seconds. */
	void begin(const QString &where, const QString &name, const QString &password);
	/* Look after a visit begun elsewhere, as the phone's first screen does. */
	void watch(const QString &key);
	/* Let go of it without leaving: somebody else watches it from here. */
	void release();
	QString host() const { return key; }

	/* The machines that let this person in before, to `found` on `context`'s
	 * thread, if it is still there; none for one who never went anywhere. */
	static void known(QObject *context, std::function<void(QList<ncfg_visited_t>)> found);

signals:
	void in(const QString &key);
	void failed(const QString &why);
	/* It has ended, at the other side or by lying idle. */
	void over(const QString &key, const QString &why);

private:
	void look();

	QString key;
	QTimer *looking;
};

#endif
