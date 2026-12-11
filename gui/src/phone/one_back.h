/*
 * one_back.h -- one press of the phone's Back is one Back.
 *
 * On Android 16 with Qt 6.12 a Back button's press arrives twice, as the key
 * and by the system's back callback: press, press, release, release. The first
 * closes a dialog, and the second is a Back of its own on the window behind it,
 * which leaves the program. Found and first answered by fuzzypickles (its
 * 2611fff1), whose rule this is: a press while the last is still down, within a
 * third of a second, is a copy, and so is the second release. A gesture's Back
 * comes once.
 *
 * And it closes what is open, a menu or a dialog, and nothing behind it.
 *
 * **Back is taken from Qt where it can be** (`take_from_android`, and
 * android/src/se/vibes/netcfgd/BackKey.java): Qt delivers it from Android's
 * thread and waits there for its own, which may itself be waiting for
 * Android's to give a drop-down just opened its surface, and Back pressed
 * while a drop-down opened froze the program for good -- bbq-predictor's
 * finding and cure (2026-12-11; the android-build skill). Taken, the key comes
 * once, queued, and a Back nothing took is this filter's to act on.
 */
#ifndef NCFG_ONE_BACK_H
#define NCFG_ONE_BACK_H

#include <QObject>

class ncfg_one_back : public QObject {
	Q_OBJECT

public:
	explicit ncfg_one_back(QObject *parent = nullptr);

#ifdef Q_OS_ANDROID
	/* Has Android give Back to this, and not to Qt. */
	static void take_from_android();
#endif

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;

private:
	/* Sends the program to the background, as Qt did for a Back nothing
	 * took. */
	static void leave();
	static bool taken;

	bool    held = false;
	quint64 pressed = 0;
	bool    copied = false;
	bool    closed = false;
};

#endif /* NCFG_ONE_BACK_H */
