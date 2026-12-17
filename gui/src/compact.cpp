/*
 * compact.cpp -- the sizes described in compact.h.
 */
#include "compact.h"

#include <QApplication>
#include <QEvent>
#include <QHeaderView>
#include <QInputDevice>
#include <QProxyStyle>
#include <QTableView>

namespace {

class compact_style : public QProxyStyle {
public:
	using QProxyStyle::QProxyStyle;

	int pixelMetric(PixelMetric metric, const QStyleOption *option,
	    const QWidget *widget) const override
	{
		switch (metric) {
		case PM_LayoutLeftMargin:
		case PM_LayoutTopMargin:
		case PM_LayoutRightMargin:
		case PM_LayoutBottomMargin:
		case PM_LayoutHorizontalSpacing:
		case PM_LayoutVerticalSpacing:
			return 4;
		default:
			return QProxyStyle::pixelMetric(metric, option, widget);
		}
	}
};

/* Every table as it is first shown, rather than at each place one is made: a
 * dialog's is as tall as the window's, and the next one written is covered. */
class compact_rows : public QObject {
public:
	using QObject::QObject;

protected:
	bool eventFilter(QObject *watched, QEvent *event) override
	{
		if (event->type() == QEvent::Polish) {
			if (auto *table = qobject_cast<QTableView *>(watched)) {
				QHeaderView *rows = table->verticalHeader();
				rows->setDefaultSectionSize(rows->minimumSectionSize());
			}
		}
		return QObject::eventFilter(watched, event);
	}
};

bool has_a_finger()
{
#ifdef Q_OS_ANDROID
	return true;
#else
	for (const QInputDevice *device : QInputDevice::devices()) {
		if (device->type() == QInputDevice::DeviceType::TouchScreen) {
			return true;
		}
	}
	return false;
#endif
}

} // namespace

void ncfg_compact(QApplication &application)
{
	if (has_a_finger()) {
		return;
	}
	/* Over the style there is, by its name: the proxy makes one of its own. */
	if (application.style() && !application.style()->name().isEmpty()) {
		application.setStyle(new compact_style(application.style()->name()));
	}
	application.installEventFilter(new compact_rows(&application));
}
