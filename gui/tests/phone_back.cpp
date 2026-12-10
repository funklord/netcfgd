/*
 * phone_back.cpp -- what a phone sends for one press of Back, replayed.
 *
 * The times are an Android 16 emulator's own with Qt 6.12, read from the
 * program's log on 2026-12-10: a button's Back comes as press, press, release,
 * release within 12 to 45 ms, and a gesture's as one of each. Sent to the
 * window, as the platform does, and counted in the widget they reach.
 *
 * HOW IT STOPS: a fixed list of events, and no loop runs.
 */
#include "../src/phone/one_back.h"

#include <QApplication>
#include <QDialog>
#include <QKeyEvent>
#include <QWidget>
#include <QWindow>

#include <cstdio>

static int failures;

static void check(int got, int want, const char *what)
{
	fprintf(stderr, "phone_back: %-58s %s\n", what, got == want ? "ok" : "FAILED");
	if (got != want) {
		fprintf(stderr, "          got %d, not %d\n", got, want);
		failures++;
	}
}

class counter : public QWidget {
public:
	int presses = 0;
	int releases = 0;

protected:
	void keyPressEvent(QKeyEvent *event) override
	{
		presses += event->key() == Qt::Key_Back;
		event->accept();
	}
	void keyReleaseEvent(QKeyEvent *event) override
	{
		releases += event->key() == Qt::Key_Back;
		event->accept();
	}
};

/* Whether it was left accepted, which is what Qt goes by: it leaves the window
 * at a release where neither that nor the last press was. */
static bool send(QWidget *to, QEvent::Type type, quint64 when)
{
	QKeyEvent event(type, Qt::Key_Back, Qt::NoModifier);

	event.setTimestamp(when);
	QCoreApplication::sendEvent(to->windowHandle(), &event);
	return event.isAccepted();
}

int main(int argc, char **argv)
{
	QApplication application(argc, argv);
	counter      window;

	window.show();
	window.activateWindow();
	window.setFocus();

	send(&window, QEvent::KeyPress, 138817);
	send(&window, QEvent::KeyPress, 138827);
	send(&window, QEvent::KeyRelease, 138829);
	send(&window, QEvent::KeyRelease, 138862);
	check(window.presses, 2, "unfiltered, a button's Back is two (the control)");

	application.installEventFilter(new ncfg_one_back(&application));
	window.presses = window.releases = 0;
	send(&window, QEvent::KeyPress, 152542);
	check(send(&window, QEvent::KeyPress, 152551), 0,
	    "the copied press is ignored, or Qt would not leave the window");
	send(&window, QEvent::KeyRelease, 152552);
	check(window.releases, 1, "  the first release is the one that counts");
	check(send(&window, QEvent::KeyRelease, 152569), 1,
	    "  and the copy is accepted, or Qt would leave the window behind");
	check(window.presses, 1, "a button's Back is one press");
	check(window.releases, 1, "  and one release");

	send(&window, QEvent::KeyPress, 166231);
	send(&window, QEvent::KeyRelease, 166231);
	check(window.presses, 2, "a gesture's, which comes once, is untouched");

	send(&window, QEvent::KeyPress, 166300);
	send(&window, QEvent::KeyRelease, 166310);
	check(window.presses, 3, "a second Back soon after a first is its own");

	send(&window, QEvent::KeyPress, 170000);
	send(&window, QEvent::KeyPress, 171000);
	check(window.presses, 5, "one whose release was lost does not take the next");

	/* With a dialog open: it goes, and nothing of that press reaches the window
	 * behind it or lets Qt leave it. */
	for (const bool twice : { true, false }) {
		QDialog dialog(&window);
		dialog.setModal(true);
		dialog.show();
		window.presses = window.releases = 0;
		const quint64 when = twice ? 180000 : 190000;
		bool          left = !send(&dialog, QEvent::KeyPress, when);
		if (twice) {
			left = !send(&window, QEvent::KeyPress, when + 10) || left;
		}
		left = !send(&window, QEvent::KeyRelease, when + 12) || left;
		if (twice) {
			left = !send(&window, QEvent::KeyRelease, when + 45) || left;
		}
		check(dialog.isVisible(), 0, twice ? "a button's Back closes the dialog that is open"
		                                   : "and so does a gesture's");
		check(window.presses + window.releases + left, 0, "  and nothing behind it");
	}
	send(&window, QEvent::KeyPress, 200000);
	send(&window, QEvent::KeyPress, 200010);
	send(&window, QEvent::KeyRelease, 200012);
	send(&window, QEvent::KeyRelease, 200045);
	check(window.presses + window.releases, 2, "the next Back is the window's again");

	fprintf(stderr, "phone_back: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
