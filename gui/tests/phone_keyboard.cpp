/*
 * phone_keyboard.cpp -- with a phone's keyboard up, every page and dialog
 * with a field still fits (project.md 10.1144).
 *
 * WHY THIS EXISTS
 *   The app's activity says `adjustResize`: the keyboard makes the window
 *   lower, where without it Android moved the whole window and, for a field
 *   near the top, down, a black strip where the clock was. A page that cannot
 *   scroll is then squeezed into what is left: on a hull phone the global
 *   page drew its buttons over each other, and the login form's fields were
 *   cut to slivers. So the window, with each page that holds a field in front,
 *   and each dialog with a field, laid out in a page of the window as
 *   in_window.cpp shows it, are given the room the keyboard leaves at a
 *   phone's width, as Android's own font sizes them; nothing that is read or
 *   pressed may then be drawn less tall than it asks, outside an area that
 *   scrolls. A form that does not fit puts its fields in a qtkit_form_area.
 *   Each dialog is also to be headed by its title, with one way out: the
 *   page's arrow and no Close of its own beside it (10.1145).
 *
 *   The room was measured on the phone rig (tests/hull/phone/hull.conf),
 *   1080 by 1920 at density 420: the keyboard begins at 1048 and the window
 *   under the status bar at 63, 985 pixels, 375 of Qt's; 372 leaves a
 *   little. A label there is 49 pixels high and a line box 70, 19 and 27 of
 *   Qt's, which a 14-pixel font gives here.
 *
 * HOW IT STOPS
 *   Every dialog is shown, measured and deleted in turn, and every page of
 *   the window brought to the front once; nothing waits on an event loop or
 *   a daemon, so it ends when the lists do.
 */

#include "../src/layout.h"
#include "../src/main_window.h"
#include "../src/ncfg_connection.h"
#include "../src/access_point_dialog.h"
#include "../src/add_network_dialog.h"
#include "../src/another_host_dialog.h"
#include "../src/apply_dialog.h"
#include "../src/block_list_dialog.h"
#include "../src/bluetooth_dialog.h"
#include "../src/device_dialog.h"
#include "../src/dns_record_dialog.h"
#include "../src/firewall_dialog.h"
#include "../src/firewall_import_dialog.h"
#include "../src/hook_dialog.h"
#include "../src/host_list_dialog.h"
#include "../src/interface_dialog.h"
#include "../src/lease_dialog.h"
#include "../src/share_dialog.h"
#include "../src/tunnel_device_dialog.h"
#include "../src/let_in_dialog.h"
#include "../src/linkset_dialog.h"
#include "../src/logins_view.h"
#include "../src/mesh_dialog.h"
#include "../src/network_dialog.h"
#include "../src/probe_dialog.h"
#include "../src/rule_dialog.h"
#include "../src/switch_dialog.h"
#include "../src/together_dialog.h"
#include "../src/unifi_dialog.h"
#include "../src/zone_dialog.h"

#include <QAbstractButton>
#include <QAbstractScrollArea>
#include <QAbstractSpinBox>
#include <QApplication>
#include <QComboBox>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QScrollBar>
#include <QStatusBar>
#include <QTabBar>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTextEdit>
#include <QToolBar>
#include <QToolButton>
#include <QVBoxLayout>

#include "../src/in_window.h"
#include "live/read_in.h"

#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_style.h>

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <utility>
#include <vector>

static int failures;

/* A phone's window with the keyboard up, and its width. */
static const int room = 372;
static const int width = 411;
/* And with it down (phone_height.cpp). */
static const int whole = 640;

static void check(bool condition, const QString &what, int height)
{
	fprintf(stderr, "%-60s %4d %s\n", qPrintable(what), height, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* The least height at the width it has: a layout of rows that flow says more
 * for a width than its minimumSizeHint() says. */
static int least(const QWidget *widget, int at)
{
	int height = qMax(widget->minimumSizeHint().height(), widget->minimumHeight());
	const QLayout *layout = widget->layout();

	if (layout && layout->hasHeightForWidth()) {
		const QMargins round = widget->contentsMargins();
		height = qMax(height, layout->minimumHeightForWidth(at - round.left() - round.right()) +
		                          round.top() + round.bottom());
	}
	return height;
}

/* Whether a field can be written in, outside any area that scrolls. */
static bool has_field(const QWidget *widget)
{
	for (const QWidget *inside : widget->findChildren<QWidget *>()) {
		const auto *line = qobject_cast<const QLineEdit *>(inside);
		const auto *plain = qobject_cast<const QPlainTextEdit *>(inside);
		const auto *text = qobject_cast<const QTextEdit *>(inside);
		const auto *spin = qobject_cast<const QAbstractSpinBox *>(inside);

		if ((line && !line->isReadOnly()) || (plain && !plain->isReadOnly()) ||
		    (text && !text->isReadOnly()) || (spin && !spin->isReadOnly())) {
			return true;
		}
	}
	return false;
}

/* What is drawn less tall than it asks, outside any area that scrolls: a
 * button over the next one, a field cut to a line of nothing. Named by class,
 * name and words, with the height it has and the one it asks for. */
static QStringList squeezed(const QWidget *top)
{
	QStringList found;

	for (const QWidget *inside : top->findChildren<QWidget *>()) {
		if (!inside->isVisible() || inside->isWindow()) {
			continue;
		}
		bool scrolled = false;
		for (const QWidget *up = inside->parentWidget(); up && up != top; up = up->parentWidget()) {
			if (qobject_cast<const QAbstractScrollArea *>(up)) {
				scrolled = true;
				break;
			}
		}
		/* What is read or pressed; what holds it gives way, and a list or a
		 * table is a scrolled area itself, and shows fewer rows. */
		if (scrolled || !(qobject_cast<const QAbstractButton *>(inside) || qobject_cast<const QLabel *>(inside) ||
		                  qobject_cast<const QLineEdit *>(inside) || qobject_cast<const QComboBox *>(inside) ||
		                  qobject_cast<const QAbstractSpinBox *>(inside) || qobject_cast<const QTabBar *>(inside)) ||
		    qobject_cast<const QAbstractSpinBox *>(inside->parentWidget())) {
			continue;
		}
		const int asked = least(inside, inside->width());
		if (inside->height() < asked) {
			const auto *button = qobject_cast<const QAbstractButton *>(inside);
			const auto *label = qobject_cast<const QLabel *>(inside);
			const QString words = button ? button->text() : label ? label->text().left(30) : QString();
			found << QStringLiteral("%1 %2 \"%3\" %4 of %5")
			             .arg(QString::fromLatin1(inside->metaObject()->className()), inside->objectName(), words)
			             .arg(inside->height())
			             .arg(asked);
		}
	}
	return found;
}

/* `widget` as a picture in $NCFG_TEST_SHOTS, where that names a directory:
 * for a person to look at, never compared. */
static void shoot(QWidget &widget, const char *name)
{
	const QString dir = qEnvironmentVariable("NCFG_TEST_SHOTS");

	if (!dir.isEmpty()) {
		widget.grab().save(dir + QLatin1Char('/') + QLatin1String(name) + QStringLiteral(".png"));
	}
}

static void bring_forward(QWidget *page)
{
	for (QWidget *inner = page; inner; inner = inner->parentWidget()) {
		QWidget *holder = inner->parentWidget() ? inner->parentWidget()->parentWidget() : nullptr;
		if (auto *tabs = qobject_cast<QTabWidget *>(holder)) {
			tabs->setCurrentWidget(inner);
		}
	}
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

	/* Android's, as tall as on the phone rig. */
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

		for (QLabel *label : window.findChildren<QLabel *>()) {
			if (label->text().startsWith(QStringLiteral("netcfgd at"))) {
				label->setText(QStringLiteral(
				    "netcfgd at host e6f854de77e0be58c9b4b2852ef13afc7138e623614c3c99dc7d2a0123456789"));
			}
		}
		/* Laid out as Android lays it, in the room the keyboard leaves
		 * whatever it asks for: Qt takes what is missing from the largest. */
		window.layout()->setSizeConstraint(QLayout::SetNoConstraint);
		window.resize(width, room);
		window.show();
		QApplication::processEvents();
		for (const QTabWidget *level : window.findChildren<QTabWidget *>()) {
			for (int at = 0; at < level->count(); at++) {
				QWidget *page = level->widget(at);

				if (qobject_cast<QTabWidget *>(page) || !has_field(page)) {
					continue;
				}
				bring_forward(page);
				window.resize(width, room);
				/* With its answer in, as it is read, and laid out for it: for one pass
				 * of the events a line that wraps anew has its old height (10.1206). */
				read_in();
				QApplication::processEvents();
				QApplication::processEvents();
				const QStringList found = squeezed(&window);
				check(found.isEmpty(), QStringLiteral("the window, %1 in front").arg(level->tabText(at)),
				      found.size());
				for (const QString &one : found.mid(0, 8)) {
					fprintf(stderr, "    %s\n", qPrintable(one));
				}
			}
		}
	}

	/* What stands round a page makes way while a field of it is written in
	 * (10.1150): the toolbar, the rows of tabs with the button at their end and
	 * the status line, but not the line that says whose machine it is. */
	qtkit_set_in_window(true);
	{
		ncfg_main_window window(&connection);

		window.layout()->setSizeConstraint(QLayout::SetNoConstraint);
		window.resize(width, whole);
		window.show();
		window.activateWindow();
		QApplication::processEvents();

		auto *field = window.findChild<QLineEdit *>(QStringLiteral("global_hostname"));
		check(field != nullptr, QStringLiteral("the global page has its host name's field"), 0);
		QWidget *page = field;
		while (page && !qobject_cast<QTabWidget *>(page->parentWidget() ? page->parentWidget()->parentWidget()
		                                                                : nullptr)) {
			page = page->parentWidget();
		}
		if (!field || !page) {
			fprintf(stderr, "phone_keyboard: FAILED\n");
			return 1;
		}
		bring_forward(page);
		field->setEnabled(true);
		QApplication::processEvents();

		QWidget       *line = nullptr;
		QList<QWidget *> round { window.findChild<QToolBar *>(), window.statusBar(),
			                     window.findChild<QToolButton *>(QStringLiteral("overflow")) };
		for (QTabBar *bar : window.findChildren<QTabBar *>()) {
			if (bar->isVisible()) {
				round << bar;
			}
		}
		for (QLabel *label : window.findChildren<QLabel *>()) {
			if (label->text().startsWith(QStringLiteral("netcfgd at"))) {
				line = label;
			}
		}
		const auto shown = [&round]() {
			int count = 0;
			for (const QWidget *part : round) {
				count += part && part->isVisible() ? 1 : 0;
			}
			return count;
		};
		check(round.size() == 5 && shown() == 5, QStringLiteral("the window has five parts round a page"), shown());
		window.resize(width, room);
		QApplication::processEvents();
		check(shown() == 5, QStringLiteral("  a window made low with no field written in keeps them"), shown());
		const int before = page->height();
		window.resize(width, whole);
		QApplication::processEvents();

		field->setFocus();
		QApplication::processEvents();
		check(QApplication::focusWidget() == field && shown() == 5,
		      QStringLiteral("  and so does one with a field and no keyboard"), shown());
		window.resize(width, room);
		QApplication::processEvents();
		QApplication::processEvents();
		check(shown() == 0, QStringLiteral("  with the keyboard up for the field they are away"), shown());
		check(line && line->isVisible(), QStringLiteral("  but for the line that says whose machine it is"), 0);
		check(page->height() >= before + 120, QStringLiteral("  and the page has their room, %1 before").arg(before),
		      page->height());
		check(squeezed(&window).isEmpty(), QStringLiteral("  with nothing drawn less than it asks"),
		      squeezed(&window).size());
		shoot(window, "way_made");

		/* A dialog opened meanwhile: as the keyboard goes they come back, and
		 * not behind the dialog, where a screen reader would read them. */
		auto *dialog = new ncfg_dns_record_dialog(&connection, {});
		dialog->setParent(&window, dialog->windowFlags());
		ncfg_open(dialog);
		QApplication::processEvents();
		window.resize(width, whole);
		QApplication::processEvents();
		QApplication::processEvents();
		check(dialog->isVisible() && shown() == 0,
		      QStringLiteral("  the keyboard gone, none is behind a dialog opened meanwhile"), shown());
		dialog->setAttribute(Qt::WA_DeleteOnClose);
		dialog->reject();
		QApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
		QApplication::processEvents();
		check(shown() == 5, QStringLiteral("  and the dialog closed, all are back"), shown());
	}
	qtkit_set_in_window(false);

	const ncfg_login_row          login {};
	const ncfg_managed_switch_row a_switch {};
	const ncfg_unifi_row          controller {};
	ncfg_network_device leased;
	leased.interface = QStringLiteral("lan0");
	leased.address = QStringLiteral("10.0.0.120");
	leased.mac = QStringLiteral("da:11:22:33:44:55");
	leased.leased = leased.block.blocked = leased.off_wifi = true;
	leased.block.hours = QStringLiteral("21:00-07:00");
	leased.access_point = QStringLiteral("home");
	const ncfg_unifi_access_point_row point {};
	const std::vector<std::pair<const char *, std::function<QDialog *()>>> dialogs = {
		{ "an access point", [&]() { return new ncfg_access_point_dialog(&connection, {}); } },
		{ "a network found", [&]() {
				return new ncfg_add_network_dialog(&connection, QStringLiteral("6e6574"),
				                                   QStringLiteral("net"), true, false);
			} },
		{ "a network found, with a login", [&]() {
				return new ncfg_add_network_dialog(&connection, QStringLiteral("6e6574"),
				                                   QStringLiteral("net"), true, true);
			} },
		{ "another host", [&]() { return new ncfg_another_host_dialog(); } },
		{ "apply", [&]() { return new ncfg_apply_dialog(&connection); } },
		{ "a block list", [&]() { return new ncfg_block_list_dialog(&connection, {}); } },
		{ "a bluetooth device", [&]() { return new ncfg_bluetooth_dialog(&connection, {}); } },
		{ "a device", [&]() { return new ncfg_device_dialog(&connection, QStringLiteral("eth0")); } },
		{ "a dns record", [&]() { return new ncfg_dns_record_dialog(&connection, {}); } },
		{ "a firewall rule", [&]() {
				return new ncfg_firewall_rule_dialog(&connection, {}, QStringLiteral("input"), -1);
			} },
		{ "a firewall to import", [&]() { return new ncfg_firewall_import_dialog(&connection); } },
		{ "a hook", [&]() { return new ncfg_hook_dialog({}); } },
		{ "a host list", [&]() { return new ncfg_host_list_dialog(&connection, {}); } },
		{ "an interface", [&]() {
				return new ncfg_interface_dialog(&connection, QStringLiteral("eth0"));
			} },
		{ "somebody let in", [&]() { return new ncfg_let_in_dialog(&connection); } },
		{ "a group of links", [&]() { return new ncfg_linkset_dialog(&connection, QString()); } },
		{ "a login", [&]() { return new ncfg_login_dialog(&connection, login, {}); } },
		{ "a mesh", [&]() { return new ncfg_mesh_dialog(&connection, {}); } },
		{ "a device on the network", [&]() { return new ncfg_lease_dialog(&connection, leased); } },
		{ "the internet shared", [&]() { return new ncfg_share_dialog(&connection); } },
		{ "a device let onto a tunnel", [&]() {
				return new ncfg_tunnel_device_dialog(&connection, QStringLiteral("wg0"));
			} },
		{ "a saved network", [&]() { return new ncfg_network_dialog(&connection, {}); } },
		{ "a probe", [&]() { return new ncfg_probe_dialog(&connection, {}); } },
		{ "a routing rule", [&]() { return new ncfg_rule_dialog(&connection, {}); } },
		{ "a switch", [&]() { return new ncfg_switch_dialog(&connection, a_switch, {}); } },
		{ "machines together", [&]() {
				return new ncfg_together_dialog({ { QStringLiteral("a"), QStringLiteral("one") },
				                                  { QStringLiteral("b"), QStringLiteral("two") } });
			} },
		{ "a UniFi controller", [&]() { return new ncfg_unifi_dialog(&connection, controller, {}); } },
		{ "a UniFi access point", [&]() { return new ncfg_unifi_access_point_dialog(point, {}, {}); } },
		{ "a zone", [&]() { return new ncfg_zone_dialog(&connection, {}); } },
	};
	/* Each dialog as in_window.cpp shows it on a phone: a page of the window,
	 * under its heading (10.1145), laid out in what the window has. */
	qtkit_set_in_window(true);
	QWidget host;
	host.resize(width, room);
	host.show();
	QApplication::processEvents();
	for (const auto &one : dialogs) {
		const QString name = QString::fromLatin1(one.first);
		QDialog      *dialog = one.second();

		dialog->setParent(&host, dialog->windowFlags());
		ncfg_open(dialog);
		QApplication::processEvents();
		if (has_field(dialog)) {
			const QStringList found = squeezed(&host);
			check(found.isEmpty(), QStringLiteral("the dialog for %1").arg(name), found.size());
			for (const QString &one_squeezed : found.mid(0, 8)) {
				fprintf(stderr, "    %s\n", qPrintable(one_squeezed));
			}
		}
		/* One heading, its title the dialog's, and one way out: no Close of
		 * the dialog's own beside the heading's arrow. */
		const auto *heading = host.findChild<QWidget *>(QStringLiteral("qtkit_heading"));
		const auto *title = host.findChild<QLabel *>(QStringLiteral("qtkit_heading_title"));
		int         ways_out = 0;
		for (const QAbstractButton *button : host.findChildren<QAbstractButton *>()) {
			if (button->isVisible() && (button->objectName() == QStringLiteral("qtkit_heading_back") ||
			                            button->text().remove(QLatin1Char('&')) == QStringLiteral("Close"))) {
				ways_out++;
			}
		}
		check(heading && heading->isVisible() && title && title->text() == dialog->windowTitle() &&
		          host.findChildren<QWidget *>(QStringLiteral("qtkit_heading")).size() == 1 && ways_out == 1,
		      QStringLiteral("  headed by its title, one way out"), ways_out);
		if (name == QStringLiteral("a group of links")) {
			shoot(host, "dialog_links");
		} else if (name == QStringLiteral("apply")) {
			shoot(host, "dialog_apply");
		}
		QPointer<QDialog> gone = dialog;
		dialog->setAttribute(Qt::WA_DeleteOnClose);
		dialog->reject();
		QApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
		QApplication::processEvents();
		check(!gone && !host.findChild<QWidget *>(QStringLiteral("qtkit_heading")),
		      QStringLiteral("  and closed, nothing of it left"), 0);
	}
	qtkit_set_in_window(false);
	fprintf(stderr, "phone_keyboard: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
