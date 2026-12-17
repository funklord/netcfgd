/*
 * one_window.h -- one netcfgd-gui to a desktop, and a second launch brings it up.
 *
 * The window goes to the tray when it is closed (project.md 10.1075), so a program
 * started from the menu again would be a second icon beside the first, and a third.
 * The first one holds a socket; a later one asks it to show its window and ends, as
 * diskcfgd-gui does it.
 *
 * An abstract socket, named for this user and this display: it goes with the program
 * however that ends, so nothing is left behind to be told from a live one. Anybody on
 * the machine could take the name first, so each side asks the kernel whose the other
 * is and has nothing to do with another user's.
 */
#ifndef NCFG_ONE_WINDOW_H
#define NCFG_ONE_WINDOW_H

#include <QObject>
#include <QString>

class QSocketNotifier;

class ncfg_one_window : public QObject {
	Q_OBJECT

public:
	/* `name` is a test's; the program's own is made from the user and display. */
	explicit ncfg_one_window(const QString &name = QString(), QObject *parent = nullptr);
	~ncfg_one_window() override;

	enum class outcome {
		first,   /* this one; `asked_for` may come */
		another, /* there is one, and it was asked if `show`: end here */
		alone,   /* the name is somebody else's: go on without */
	};
	outcome claim(bool show);

	/* Whether a later launch has asked so far: one that comes before there is a
	 * window to show, or an event loop to hear it in, as at a login. */
	bool was_asked();

signals:
	void asked_for();

private:
	void answer();

	QByteArray       name;
	int              held = -1;
	bool             asked = false;
	QSocketNotifier *waiting = nullptr;
};

#endif /* NCFG_ONE_WINDOW_H */
