#include "layout.h"

#include <QComboBox>
#include <QDialog>
#include <QEvent>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QMainWindow>
#include <QMessageBox>
#include <QPointer>
#include <QTimer>
#include <QtMath>
#ifdef Q_OS_ANDROID
#  include <QJniEnvironment>
#  include <QJniObject>
#endif

ncfg_layout ncfg_layout_for_device()
{
#ifdef Q_OS_ANDROID
	return ncfg_layout::mobile;
#else
	return ncfg_layout::desktop;
#endif
}

ncfg_layout ncfg_layout_resolve(const QString &preference)
{
	if (preference == QStringLiteral("desktop")) {
		return ncfg_layout::desktop;
	}
	if (preference == QStringLiteral("mobile")) {
		return ncfg_layout::mobile;
	}
	return ncfg_layout_for_device();
}

QWidget *ncfg_labelled(const QString &label, QWidget *field, QWidget *parent)
{
	auto *piece = new QWidget(parent);
	auto *row = new QHBoxLayout(piece);
	auto *words = new QLabel(label, piece);

	row->setContentsMargins(0, 0, 0, 0);
	words->setBuddy(field);
	row->addWidget(words);
	row->addWidget(field);
	return piece;
}

/*
 * How far Android's bars lie over a window that fills the screen, in its own
 * pixels (10.991); nothing elsewhere. ClearOfBars.java measures it, on
 * Android's thread, and this only reads what it last found.
 */
static QMargins bars_over(const QWidget *window)
{
#ifdef Q_OS_ANDROID
	QJniObject  found = QJniObject::callStaticObjectMethod("se/vibes/netcfgd/ClearOfBars", "over",
	                                                       "()[I");
	QJniEnvironment env;

	if (!found.isValid() || env->GetArrayLength(found.object<jintArray>()) != 4) {
		return QMargins();
	}
	jint        side[4];
	const qreal ratio = window->devicePixelRatio();

	env->GetIntArrayRegion(found.object<jintArray>(), 0, 4, side);
	return QMargins(qCeil(side[0] / ratio), qCeil(side[1] / ratio), qCeil(side[2] / ratio),
	                qCeil(side[3] / ratio));
#else
	Q_UNUSED(window);
	return QMargins();
#endif
}

/* The main window and every dialog fill a phone's screen; a message box and
 * a drop-down do not. */
static bool fills_the_screen(const QWidget *window)
{
	return qobject_cast<const QMainWindow *>(window) ||
	       (qobject_cast<const QDialog *>(window) && !qobject_cast<const QMessageBox *>(window));
}

static void keep_clear(QWidget *window)
{
	const QMargins clear = bars_over(window);

	if (window->contentsMargins() != clear) {
		window->setContentsMargins(clear);
	}
}

/* A sentence wraps, and a choice is ten characters wide. */
static void fit(QObject *object)
{
	if (auto *label = qobject_cast<QLabel *>(object)) {
		label->setWordWrap(true);
	} else if (auto *combo = qobject_cast<QComboBox *>(object)) {
		combo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
		combo->setMinimumContentsLength(10);
	}
}

bool ncfg_mobile_fit::eventFilter(QObject *watched, QEvent *event)
{
	/* Before each widget is first shown, for one made after its window. */
	if (event->type() == QEvent::Polish) {
		fit(watched);
	}
	if (event->type() == QEvent::Show) {
		auto *widget = qobject_cast<QWidget *>(watched);
		auto *dialog = qobject_cast<QDialog *>(watched);

		/* The whole window when it is shown, since the pages behind its tabs
		 * are not polished until they are shown, and their width is the
		 * window's all the same. A message box is a sentence and two buttons,
		 * and already fits. */
		if (widget && widget->isWindow() && !qobject_cast<QMessageBox *>(widget)) {
			for (QWidget *inside : widget->findChildren<QWidget *>()) {
				fit(inside);
			}
			for (QFormLayout *form : widget->findChildren<QFormLayout *>()) {
				form->setRowWrapPolicy(QFormLayout::WrapAllRows);
			}
		}
		if (dialog && !qobject_cast<QMessageBox *>(dialog)) {
			dialog->setWindowState(dialog->windowState() | Qt::WindowMaximized);
		}
		/* Clear of the bars now, and again once Android has laid its own
		 * out, which may be after the window is first shown. */
		if (widget && widget->isWindow() && fills_the_screen(widget)) {
			const QPointer<QWidget> later(widget);

			keep_clear(widget);
			for (const int wait : {300, 1500}) {
				QTimer::singleShot(wait, widget, [later]() {
					if (later) {
						keep_clear(later);
					}
				});
			}
		}
	}
	if (event->type() == QEvent::Resize) {
		auto *widget = qobject_cast<QWidget *>(watched);

		if (widget && widget->isWindow() && fills_the_screen(widget)) {
			keep_clear(widget);
		}
	}
	return QObject::eventFilter(watched, event);
}
