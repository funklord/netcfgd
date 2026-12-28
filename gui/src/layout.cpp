#include "layout.h"

#include <qtkit/qtkit_field.h>

#include <QPlainTextEdit>
#include <QInputMethod>
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QEvent>
#include <QFormLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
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

void ncfg_wide_enough(QLineEdit *field)
{
	const int words = field->fontMetrics().horizontalAdvance(field->placeholderText());

	field->setMinimumWidth(qMin(words + 2 * field->fontMetrics().averageCharWidth() + 8, 300));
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

/* The main window fills a phone's screen, and a dialog that qtkit has given
 * all of it: one that asks for most of it (qtkit_fill_screen_by_dialogs). A
 * question of a line or two, a message box and a drop-down do not, and the
 * bars do not lie over them. */
static bool fills_the_screen(const QWidget *window)
{
	return qobject_cast<const QMainWindow *>(window) ||
	       (qobject_cast<const QDialog *>(window) && !qobject_cast<const QMessageBox *>(window) &&
	        (window->windowState() & (Qt::WindowMaximized | Qt::WindowFullScreen)));
}

static void keep_clear(QWidget *window)
{
	const QMargins clear = bars_over(window);

	if (window->contentsMargins() != clear) {
		window->setContentsMargins(clear);
	}
}

/* A sentence wraps, and a choice is ten characters wide. A check box and a radio
 * button wrap by themselves, being qtkit's (qtkit_wrapping_check.h). */
static void fit(QObject *object)
{
	if (auto *label = qobject_cast<QLabel *>(object)) {
		label->setWordWrap(true);
	} else if (auto *combo = qobject_cast<QComboBox *>(object)) {
		combo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
		combo->setMinimumContentsLength(10);
	} else if (auto *field = qobject_cast<QLineEdit *>(object)) {
		/* What is typed here is a name, an address or a piece of configuration,
		 * and a phone's keyboard capitalises the first letter and puts a word it
		 * knows in place of one it does not: qtkit's plain typing (10.1125),
		 * added to whatever else a field asks of the keyboard. */
		qtkit_plain_typing(field);
	} else if (auto *text = qobject_cast<QPlainTextEdit *>(object)) {
		if (!text->isReadOnly()) {
			qtkit_plain_typing(text);
		}
	}
}

/*
 * The keyboard came or went: what fills the screen is laid out above it. It rises
 * over the bottom, where a dialog has its buttons and a long form the field being
 * typed in (first seen on a hull phone, 2026-12-16). Android says how high it is
 * only once it is up, so it is measured again as it rises and after.
 */
static void clear_of_keyboard()
{
#ifdef Q_OS_ANDROID
	QJniObject::callStaticMethod<void>("se/vibes/netcfgd/ClearOfBars", "again", "()V");
#endif
	for (QWidget *window : QApplication::topLevelWidgets()) {
		if (window->isVisible() && fills_the_screen(window)) {
			keep_clear(window);
		}
	}
}

/* How many fits are alive: a test makes one on its stack for a dialog, and the
 * layout is the desktop's again once it is gone. */
static int fits_alive;

bool ncfg_layout_is_mobile()
{
	return fits_alive > 0;
}

ncfg_mobile_fit::~ncfg_mobile_fit()
{
	fits_alive--;
}

ncfg_mobile_fit::ncfg_mobile_fit(QObject *parent) : QObject(parent)
{
	fits_alive++;
	connect(QGuiApplication::inputMethod(), &QInputMethod::visibleChanged, this, [this]() {
		for (const int wait : {0, 300, 800}) {
			QTimer::singleShot(wait, this, &clear_of_keyboard);
		}
	});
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
		if (widget && (widget->isWindow() || dialog) && !qobject_cast<QMessageBox *>(widget)) {
			for (QWidget *inside : widget->findChildren<QWidget *>()) {
				fit(inside);
			}
			for (QFormLayout *form : widget->findChildren<QFormLayout *>()) {
				form->setRowWrapPolicy(QFormLayout::WrapAllRows);
			}
		}
		/* A dialog that asks for most of the screen is given all of it by
		 * qtkit, which this maximised every dialog for until 10.1125. Clear
		 * of the bars now, and again once Android has laid its own out,
		 * which may be after the window is first shown; asked each time, as
		 * qtkit maximises after this has seen the window shown. */
		if (widget && widget->isWindow() &&
		    (qobject_cast<QMainWindow *>(widget) || (dialog && !qobject_cast<QMessageBox *>(dialog)))) {
			const QPointer<QWidget> later(widget);

			if (fills_the_screen(widget)) {
				keep_clear(widget);
			}
			for (const int wait : {300, 1500}) {
				QTimer::singleShot(wait, widget, [later]() {
					if (later && fills_the_screen(later)) {
						keep_clear(later);
					}
				});
			}
		}
	}
	if (event->type() == QEvent::Resize || event->type() == QEvent::WindowStateChange) {
		auto *widget = qobject_cast<QWidget *>(watched);

		if (widget && widget->isWindow() && fills_the_screen(widget)) {
			keep_clear(widget);
		}
	}
	return QObject::eventFilter(watched, event);
}
