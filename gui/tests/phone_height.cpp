/*
 * phone_height.cpp -- no page makes the window taller than a phone's screen
 * (project.md 10.1136).
 *
 * WHY THIS EXISTS
 *   The UniFi tab's six tables asked for 727 pixels on a phone with a
 *   finger. A tab widget asks for its tallest page, shown or not, so
 *   the whole window asked for 945, about 400 past the bottom of a phone's
 *   screen, and the links tab's line and buttons under its table could be
 *   neither seen nor reached: `make hull-phone-reader` failed at "the window
 *   did not read the host's links". phone_fit measures widths, and a
 *   desktop has height to spare and shows none of it, so the next tall page
 *   would do it again without a word. So the window is built as the app
 *   builds it on a phone -- a finger, qtkit_start(), the mobile fit -- and
 *   it and every page behind every tab is asked for its least height.
 *
 *   The phone rig (tests/hull/phone/hull.conf) is 1080 by 1920 at density
 *   420: 731 pixels down, less Android's status bar of 24 and navigation bar
 *   of 48, is 659. 640 leaves a little of that.
 *
 * HOW IT STOPS
 *   The window is shown once, every page is measured where it stands, and
 *   the window is deleted; nothing waits on an event loop or a daemon, so it
 *   ends when the pages do.
 */

#include "../src/layout.h"
#include "../src/main_window.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QLabel>
#include <QLayout>
#include <QTabWidget>
#include <QTemporaryDir>

#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_style.h>

#include <cstdio>
#include <cstdlib>

static int failures;

/* A phone's screen, less its bars, less a little. */
static const int tallest = 640;

static void check(bool condition, const QString &what, int height)
{
	fprintf(stderr, "%-60s %4d %s\n", qPrintable(what), height, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* The least height at the width it has: a layout of rows that flow says more
 * for a width than its minimumSizeHint() says, and the global page asked for
 * 352 by the one and 610 by the other (10.1144). */
static int wanted_height(const QWidget *widget)
{
	int height = qMax(widget->minimumSizeHint().height(), widget->minimumHeight());
	const QLayout *layout = widget->layout();

	if (layout && layout->hasHeightForWidth()) {
		const QMargins round = widget->contentsMargins();
		height = qMax(height, layout->minimumHeightForWidth(widget->width() - round.left() - round.right()) +
		                          round.top() + round.bottom());
	}
	return height;
}

/* "configuration / unifi": each tab's words from the window down. */
static QString path_of(const QTabWidget *level, int index, const QWidget *window)
{
	QString path = level->tabText(index);

	for (const QWidget *page = level; page && page != window; page = page->parentWidget()) {
		const auto *above = qobject_cast<const QTabWidget *>(page->parentWidget()
		                                                         ? page->parentWidget()->parentWidget()
		                                                         : nullptr);
		if (!above) {
			continue;
		}
		const int at = above->indexOf(const_cast<QWidget *>(page));
		if (at >= 0) {
			path = above->tabText(at) + QStringLiteral(" / ") + path;
		}
	}
	return path;
}

int main(int argc, char **argv)
{
	QTemporaryDir empty;
	setenv("XDG_RUNTIME_DIR", qPrintable(empty.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(empty.path()), 1);
	if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
		qputenv("QT_QPA_PLATFORM", "offscreen");
	}
	QApplication app(argc, argv);
	QFont font = QApplication::font();

	/* Android's, as tall as on the phone rig: a label 19 high, a line box 27
	 * (phone_keyboard.cpp). The desktop's left the pages 5% short. */
	font.setPixelSize(14);
	QApplication::setFont(font);
	/* As main() does on a phone, where there is a finger. */
	qtkit_set_finger(1);
	/* qtkit's style, which qtkit_follow_desktop() puts over the platform's:
	 * the touch sizes the mobile fit asks for are its (10.1149). */
	qtkit_style::install(app);
	qtkit_start(app);
	app.installEventFilter(new ncfg_mobile_fit(&app));
	ncfg_connection connection;

	{
		ncfg_main_window window(&connection);

		/* A host's whole key, which is what the line holds on a phone, and
		 * at 411 wide it takes two lines. */
		for (QLabel *label : window.findChildren<QLabel *>()) {
			if (label->text().startsWith(QStringLiteral("netcfgd at"))) {
				label->setText(QStringLiteral(
				    "netcfgd at host e6f854de77e0be58c9b4b2852ef13afc7138e623614c3c99dc7d2a0123456789"));
			}
		}
		window.resize(411, tallest);
		window.show();
		QApplication::processEvents();
		/* Each page, and the window with it in front: a tab widget asks the
		 * page in front for its height at a width (qtkit_tabs), and a page of
		 * rows that flow said 352 alone and 610 at a phone's width, so the
		 * window ran past the screen's bottom once the page had been shown. */
		for (QTabWidget *level : window.findChildren<QTabWidget *>()) {
			for (int at = 0; at < level->count(); at++) {
				QWidget  *page = level->widget(at);
				const int height = wanted_height(page);

				check(height <= tallest, path_of(level, at, &window), height);
				if (qobject_cast<QTabWidget *>(page)) {
					continue;
				}
				for (QWidget *inner = page; inner; inner = inner->parentWidget()) {
					QWidget *holder = inner->parentWidget() ? inner->parentWidget()->parentWidget() : nullptr;
					if (auto *tabs = qobject_cast<QTabWidget *>(holder)) {
						tabs->setCurrentWidget(inner);
					}
				}
				window.resize(411, tallest);
				QApplication::processEvents();
				/* What stands round the page, as the window is laid out, and
				 * the least the page asks for at its width. */
				const int whole = window.height() - page->height() + height;
				check(whole <= tallest, QStringLiteral("the window, %1 in front").arg(path_of(level, at, &window)),
				      whole);
			}
		}
	}
	fprintf(stderr, "phone_height: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
