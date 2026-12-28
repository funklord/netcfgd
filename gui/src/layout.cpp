#include "layout.h"

#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_finger.h>
#include <qtkit/qtkit_fit.h>

#include <QPlainTextEdit>
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QEvent>
#include <QFormLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QInputMethod>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QMessageBox>
#include <QScrollArea>
#include <QScrollBar>
#include <QTimer>
#include <QVBoxLayout>

Q_LOGGING_CATEGORY(layout_log, "netcfgd.gui.layout", QtInfoMsg)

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

void ncfg_page_scrolls(QWidget *page)
{
	QLayout *own = page->layout();

	if (!own) {
		return;
	}
	auto *form = new QWidget(page);

	/* Taken from the page with its widgets, as Designer moves a layout. */
	form->setLayout(own);
	auto *area = new qtkit_form_area(form, page);
	area->setObjectName(page->objectName().isEmpty() ? QStringLiteral("page_area")
	                                                 : page->objectName() + QStringLiteral("_area"));
	qtkit_scroll_by_finger(area);
	auto *column = new QVBoxLayout(page);
	column->setContentsMargins(0, 0, 0, 0);
	column->addWidget(area);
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
 * The field written in, in sight above the keyboard (10.1144). The window is as
 * high as the keyboard leaves it (`adjustResize`), and a form scrolls in what is
 * left; but nothing scrolled it to the field, and on a hull phone the keyboard's
 * Next left the outer identity of a login cut in half at the area's edge, and a
 * field low on the global page out of sight. Each area round the field, the
 * innermost first, shows it.
 */
static void keep_focus_seen()
{
	QWidget *focus = QApplication::focusWidget();

	if (!focus || !QGuiApplication::inputMethod()->isVisible()) {
		return;
	}
	for (QWidget *up = focus->parentWidget(); up; up = up->parentWidget()) {
		auto *area = qobject_cast<QScrollArea *>(up);

		if (area && area->widget() && area->widget()->isAncestorOf(focus)) {
			const int was = area->verticalScrollBar()->value();

			area->ensureWidgetVisible(focus, 0, focus->height() / 2);
			if (area->verticalScrollBar()->value() != was) {
				qCDebug(layout_log, "the %s %s scrolled into sight above the keyboard, %d to %d in %s",
				        focus->metaObject()->className(), qPrintable(focus->objectName()), was,
				        area->verticalScrollBar()->value(), qPrintable(area->objectName()));
			}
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
	/* As the keyboard comes, and as the window has been made lower for it,
	 * which is later; and as the focus moves while it is up. */
	const auto soon = [this]() {
		for (const int wait : { 0, 300, 800 }) {
			QTimer::singleShot(wait, this, &keep_focus_seen);
		}
	};
	connect(QGuiApplication::inputMethod(), &QInputMethod::visibleChanged, this, soon);
	connect(QGuiApplication::inputMethod(), &QInputMethod::keyboardRectangleChanged, this, soon);
	connect(qApp, &QApplication::focusChanged, this, soon);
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
	}
	return QObject::eventFilter(watched, event);
}
