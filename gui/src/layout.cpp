#include "layout.h"

#include <QComboBox>
#include <QDialog>
#include <QEvent>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>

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
	}
	return QObject::eventFilter(watched, event);
}
