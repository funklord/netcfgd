#include "layout.h"

#include <QPlainTextEdit>
#include <QInputMethod>
#include <QApplication>
#include <QAction>
#include <QCheckBox>
#include <QClipboard>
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
#include <QPainter>
#include <QPointer>
#include <QRadioButton>
#include <QTextLayout>
#include <QTextOption>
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

ncfg_wrapping_label::ncfg_wrapping_label(QWidget *parent) : QLabel(parent)
{
	auto *copy = new QAction(QStringLiteral("Copy"), this);

	connect(copy, &QAction::triggered, this,
	        [this]() { QGuiApplication::clipboard()->setText(text()); });
	addAction(copy);
	setContextMenuPolicy(Qt::ActionsContextMenu);
	QSizePolicy policy = sizePolicy();
	policy.setHeightForWidth(true);
	setSizePolicy(policy);
}

static QTextOption wrap_anywhere()
{
	QTextOption wrap(Qt::AlignLeft | Qt::AlignTop);

	wrap.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
	return wrap;
}

bool ncfg_wrapping_label::hasHeightForWidth() const
{
	return true;
}

int ncfg_wrapping_label::heightForWidth(int width) const
{
	return laid_out(width);
}

QSize ncfg_wrapping_label::minimumSizeHint() const
{
	return QSize(fontMetrics().averageCharWidth() * 8, fontMetrics().height());
}

QSize ncfg_wrapping_label::sizeHint() const
{
	return QSize(fontMetrics().horizontalAdvance(text()), fontMetrics().height());
}

void ncfg_wrapping_label::paintEvent(QPaintEvent *)
{
	QPainter painter(this);

	painter.setPen(palette().color(QPalette::WindowText));
	painter.drawText(QRectF(contentsRect()), text(), wrap_anywhere());
}

int ncfg_wrapping_label::laid_out(int width) const
{
	QTextLayout layout(text(), font());
	qreal       height = 0;

	layout.setTextOption(wrap_anywhere());
	layout.beginLayout();
	for (QTextLine line = layout.createLine(); line.isValid(); line = layout.createLine()) {
		line.setLineWidth(qMax(width, 1));
		height += line.height();
	}
	layout.endLayout();
	return qMax(qCeil(height), fontMetrics().height());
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

/*
 * A check box's sentence on lines of its own, since a check box cannot wrap
 * one: "Arm a confirm window; the change is undone unless confirmed" was a
 * dialog's minimum width (10.992). Broken between words, once.
 */
static void wrap_button(QAbstractButton *button)
{
	const QFontMetrics metrics = button->fontMetrics();
	const int          most = 260;

	if (button->text().contains(QLatin1Char('\n')) ||
	    metrics.horizontalAdvance(button->text()) <= most) {
		return;
	}
	QStringList lines;
	QString     line;

	for (const QString &word : button->text().split(QLatin1Char(' '))) {
		const QString longer = line.isEmpty() ? word : line + QLatin1Char(' ') + word;

		if (!line.isEmpty() && metrics.horizontalAdvance(longer) > most) {
			lines << line;
			line = word;
		} else {
			line = longer;
		}
	}
	lines << line;
	button->setText(lines.join(QLatin1Char('\n')));
}

/* A sentence wraps, and a choice is ten characters wide. */
static void fit(QObject *object)
{
	if (auto *label = qobject_cast<QLabel *>(object)) {
		label->setWordWrap(true);
	} else if (qobject_cast<QCheckBox *>(object) || qobject_cast<QRadioButton *>(object)) {
		wrap_button(static_cast<QAbstractButton *>(object));
	} else if (auto *combo = qobject_cast<QComboBox *>(object)) {
		combo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
		combo->setMinimumContentsLength(10);
	} else if (auto *field = qobject_cast<QLineEdit *>(object)) {
		/* What is typed here is a name, an address or a piece of configuration,
		 * and a phone's keyboard capitalises the first letter and puts a word it
		 * knows in place of one it does not. One that says otherwise, as a
		 * password does, is left. */
		if (field->inputMethodHints() == Qt::ImhNone) {
			field->setInputMethodHints(Qt::ImhNoPredictiveText | Qt::ImhNoAutoUppercase);
		}
	} else if (auto *text = qobject_cast<QPlainTextEdit *>(object)) {
		if (!text->isReadOnly()) {
			text->setInputMethodHints(text->inputMethodHints() | Qt::ImhNoPredictiveText |
			                          Qt::ImhNoAutoUppercase);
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

ncfg_mobile_fit::ncfg_mobile_fit(QObject *parent) : QObject(parent)
{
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
		if (dialog && dialog->isWindow() && !qobject_cast<QMessageBox *>(dialog)) {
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
