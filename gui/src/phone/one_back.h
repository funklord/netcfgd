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
 */
#ifndef NCFG_ONE_BACK_H
#define NCFG_ONE_BACK_H

#include <QObject>

class ncfg_one_back : public QObject {
	Q_OBJECT

public:
	explicit ncfg_one_back(QObject *parent = nullptr);

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;

private:
	bool    held = false;
	quint64 pressed = 0;
	bool    copied = false;
	bool    closed = false;
};

#endif /* NCFG_ONE_BACK_H */
