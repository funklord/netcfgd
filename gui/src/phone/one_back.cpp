/*
 * one_back.cpp -- the filter described in one_back.h.
 */
#include "one_back.h"
#include "../in_window.h"

#include <QApplication>
#include <QKeyEvent>
#include <QWidget>

#ifdef Q_OS_ANDROID
#include <QJniEnvironment>
#include <QJniObject>

#include <qpa/qwindowsysteminterface.h>
#endif

bool ncfg_one_back::taken = false;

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
		} else if (ncfg_close_in_window()) {
			closed = true;
			event->accept();
		} else if (taken) {
			/* Nothing was open, so this Back was for the program; with the
			 * key taken from Qt, Qt no longer sends it to the background. */
			leave();
			event->accept();
			return true;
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

#ifdef Q_OS_ANDROID

/*
 * On Android's own thread. Queued among the touches that came before it,
 * and not waited for: see BackKey.java.
 */
static void back_pressed(JNIEnv *, jclass)
{
	for (const QEvent::Type type : {QEvent::KeyPress, QEvent::KeyRelease}) {
		QWindowSystemInterface::handleKeyEvent<QWindowSystemInterface::AsynchronousDelivery>(
		    nullptr, type, Qt::Key_Back, Qt::NoModifier);
	}
}

void ncfg_one_back::take_from_android()
{
	const char *const class_name = "se/vibes/netcfgd/BackKey";
	const JNINativeMethod methods[] = {
		{ "pressed", "()V", reinterpret_cast<void *>(back_pressed) },
	};
	QJniEnvironment env;

	/* Where it cannot be had, Qt keeps Back, and with it what it does to
	 * a Back nothing took. */
	if (!env.registerNativeMethods(class_name, methods, 1)) {
		qWarning("netcfgd: Back is left to Qt");
		return;
	}
	taken = true;
	QJniObject::callStaticMethod<void>(class_name, "take", "(Landroid/content/Context;)V",
	    QNativeInterface::QAndroidApplication::context().object());
}

void ncfg_one_back::leave()
{
	QNativeInterface::QAndroidApplication::runOnAndroidMainThread([] {
		QJniObject(QNativeInterface::QAndroidApplication::context())
		    .callMethod<jboolean>("moveTaskToBack", "(Z)Z", true);
	});
}

#else

void ncfg_one_back::leave()
{
}

#endif
