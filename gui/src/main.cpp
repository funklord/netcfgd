/*
 * main.cpp -- start, connect, show.
 *
 * The one argument is the socket, because the first thing an operator does
 * with a client that can reach more than one machine is point it at a
 * different one. Everything else the connection resolves for itself, through
 * the same rules `ncfg` uses -- two clients that disagreed about which daemon
 * they meant would be a bad hour for somebody.
 */
#include "compact.h"
#include "in_window.h"
#include "main_window.h"
#include "ncfg_connection.h"
#include "tray.h"

#include <QApplication>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QMessageBox>
#include <QSystemTrayIcon>
#include <QThread>
#include <QTimer>

#include <cstdio>
#include <cstring>

/* `VERSION`, by gui.pro; a build that reads no .pro says so rather than guess. */
#if __has_include("version_stamp.h")
#include "version_stamp.h"
#endif
#ifndef NETCFGD_VERSION_TEXT
#define NETCFGD_VERSION_TEXT "(version not given to this build)"
#endif

#include "layout.h"

#include <local/rpc.h>

#include <QLoggingCategory>

Q_LOGGING_CATEGORY(rpc_log, "netcfgd.gui.fuzznet", QtInfoMsg)

/*
 * **fuzznet's typed client says what it did into the window's log** (its sec
 * 2090): a refusal or a call that went unanswered at info, the rest at debug,
 * under `netcfgd.gui.fuzznet`. Set as the program starts, before a pane's read
 * or the machine list asks on a thread of its own: it is the one setting every
 * handle made after it takes. It was never set, and the client said nothing.
 */
static void rpc_said(void *, fzn_entry_level_t level, const char *subsystem, const char *text)
{
	if (level <= FZN_ENTRY_NOTE)
		qCInfo(rpc_log, "[%s] %s", subsystem ? subsystem : "rpc", text ? text : "");
	else
		qCDebug(rpc_log, "[%s] %s", subsystem ? subsystem : "rpc", text ? text : "");
}

#include <qtkit/qtkit_single_instance.h>
#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_theme.h>
#include <qtkit/qtkit_upgrade.h>

#include <QFileInfo>
#ifdef Q_OS_ANDROID
#  include <qtkit/qtkit_back_key.h>
#  include "phone/alarm_watch.h"
#  include "phone/pair_page.h"
#  include "phone/phone_host.h"
#  include <QStandardPaths>
extern "C" {
#  include "ncfg_fuzznet.h"
}
#endif

#ifdef NETCFGD_QTTY
#  include <qtty/qtty.h>
#  include <unistd.h>

/*
 * Which frontend, decided before QApplication exists.
 *
 * `Qtty::prepare_environment()` sets QT_QPA_PLATFORM and QApplication reads
 * that in its constructor, so this cannot wait for QCommandLineParser -- the
 * parser needs an application. The flags are registered with the parser too,
 * further down, or it would reject the one that got us here.
 */
static bool want_tui(int argc, char **argv)
{
	/* Policy builds: a package that must carry only one frontend. They trim
	 * *code paths*, never libraries -- the TUI is these QWidgets on a
	 * character grid, so libQt6Widgets is linked either way. Honoured here
	 * because qtty defines them and netcfgd did not read them, which made a
	 * `DEFINES+=QTTY_NO_GUI` build byte-for-byte identical to a plain one:
	 * the variant existed in the compiler's arguments and nowhere else. */
#if defined(QTTY_NO_TUI)
	(void)argc;
	(void)argv;
	return false;
#elif defined(QTTY_NO_GUI)
	(void)argc;
	(void)argv;
	return true;
#else
	for (int i = 1; i < argc; ++i) {
		if (!qstrcmp(argv[i], "--tui"))
			return true;
		if (!qstrcmp(argv[i], "--gui"))
			return false;
	}
	/* Invoked through a -tui symlink, which is how a terminal-only command
	 * name is given to somebody who should not have to remember a flag. */
	if (QFileInfo(QString::fromLocal8Bit(argv[0])).fileName().endsWith(
	        QStringLiteral("-tui")))
		return true;
	/* Otherwise: a session with no display, on a terminal, wants the TUI.
	 * Both halves matter -- a GUI session running this from a terminal
	 * emulator has a display and should get the window. */
	const bool display = qEnvironmentVariableIsSet("WAYLAND_DISPLAY")
	                  || qEnvironmentVariableIsSet("DISPLAY");
	return !display && isatty(1);
#endif
}
#else
/*
 * Was the terminal frontend asked for, in a build that has none?
 *
 * **The silent case, reported from an install**: "netcfgd-tui is the same as
 * netcfgd-gui, and there is no --tui argument". Both halves are true and
 * neither says why. `install-gui` makes the `netcfgd-tui` symlink
 * unconditionally, and everything that reads it is behind `NETCFGD_QTTY` --
 * so a build whose qtty submodule was never checked out installs a terminal
 * command that opens a window, and refuses `--tui` as an unknown option.
 *
 * A feature that goes missing has to say so where somebody is looking, and
 * the place somebody is looking is the command they just typed. This is the
 * same argv scan `want_tui` does, kept deliberately in step with it: the two
 * must agree about what "asked for the TUI" means, or the refusal fires on a
 * different set of invocations than the frontend would have.
 */
static bool asked_for_tui(int argc, char **argv)
{
	for (int i = 1; i < argc; ++i) {
		if (!qstrcmp(argv[i], "--tui"))
			return true;
		if (!qstrcmp(argv[i], "--gui"))
			return false;
	}
	return QFileInfo(QString::fromLocal8Bit(argv[0]))
	    .fileName()
	    .endsWith(QStringLiteral("-tui"));
}
#endif

int main(int argc, char **argv)
{
	fzn_rpc_log_to(rpc_said, nullptr);
#ifdef Q_OS_ANDROID
	if (ncfg_alarm_job_wanted(argc, argv)) {
		return ncfg_alarm_job(argc, argv);
	}
#endif
	/* Before QApplication, so that it answers with no display. The first line is
	 * the program and its version alone, for whatever reads it. */
	if (argc == 2 && strcmp(argv[1], "--version") == 0) {
		printf("netcfgd-gui %s\nCopyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>\n",
		       NETCFGD_VERSION_TEXT);
		return 0;
	}
#ifndef NETCFGD_QTTY
	/* Before QApplication: this must work with no display, which is the
	 * situation somebody typing `netcfgd-tui` is usually in. */
	if (asked_for_tui(argc, argv)) {
		fprintf(stderr,
		    "netcfgd-tui: this build has no terminal frontend, so there is nothing to "
		    "run.\n"
		    "  It is compiled in when the `qtty` submodule is checked out and built:\n"
		    "    git submodule update --init && make gui\n"
		    "  A package built from a clone without `--recurse-submodules` gets the\n"
		    "  window and not the terminal, and installs this name anyway.\n"
		    "  The desktop window is `netcfgd-gui`.\n");
		return 2;
	}
#endif
#ifdef NETCFGD_QTTY
	const bool tui = want_tui(argc, argv);
	if (tui)
		Qtty::prepare_environment();
#endif
	QApplication application(argc, argv);
#ifdef NETCFGD_QTTY
	/* Before any widget is constructed: setup() settles the font and style,
	 * and the shared UI derives its metrics from them. After a widget exists
	 * it is too late for that widget. */
	if (tui)
		Qtty::setup(application);
#endif
	QApplication::setApplicationName(QStringLiteral("netcfgd-gui"));
	/* The menu entry's id (desktop-entry skill): how a Wayland compositor and
	 * a taskbar match this window to `se.vibes.netcfgd.desktop` and its icon. */
	QGuiApplication::setDesktopFileName(QStringLiteral("se.vibes.netcfgd"));
	/*
	 * **A dark window on a dark desktop.** Qt alone hands a TDE or LXQt
	 * session its light palette, so the window glared white there; qtkit
	 * asks the desktop and follows it when it changes. Not in the TUI,
	 * whose palette is qtty's character grid. `NETCFGD_GUI_THEME` is the
	 * override, `dark` or `light`, for a desktop that reports neither.
	 */
	bool follows_desktop = true;
#ifdef NETCFGD_QTTY
	follows_desktop = !tui;
#endif
	if (follows_desktop)
		ncfg_compact(application);
	if (follows_desktop)
		qtkit_follow_desktop(application, "NETCFGD_GUI_THEME");
	/*
	 * **Every mend qtkit makes of a whole program**, after the theme and the
	 * font and before the first window (qtkit_start.h), and the ones it makes
	 * later with nothing to add here. Among them what this called one by one:
	 * a second window made safe for TalkBack (in_window.h), a network's name
	 * shown as written rather than as markup -- one called `<b>...` styled the
	 * label that quoted it --, the phone's own font size, a table's Copy of
	 * what is chosen rather than the current cell (the holder, 2026-12-13),
	 * and on a phone the menus Qt opens by itself as sheets, which
	 * ncfg_in_window_menus did. None is left out: no list here has a scroller
	 * of its own, and labels were shown as written already.
	 */
	qtkit_start(application);

	QCommandLineParser parser;
	parser.setApplicationDescription(
	    QStringLiteral("A client for netcfgd. Shows what the machine is doing, what "
	               "would change and why, and what has happened since you looked. "
	               "Changes nothing without showing the plan first."));
	parser.addHelpOption();
	QCommandLineOption socket_option(
	    QStringList() << QStringLiteral("socket"),
	    QStringLiteral("The daemon's control socket. Defaults to $NCFG_RUN_DIR or the "
	               "installed location."),
	    QStringLiteral("path"));
	parser.addOption(socket_option);
	QCommandLineOption at_option(
	    QStringList() << QStringLiteral("at"),
	    QStringLiteral("Another node of this estate, by its key in hex, asked through your "
	               "own node: `ncfg hosts` lists them."),
	    QStringLiteral("key"));
	parser.addOption(at_option);
	QCommandLineOption layout_option(
	    QStringList() << QStringLiteral("layout"),
	    QStringLiteral("auto, desktop or mobile: how this window is shown. Auto is the "
	               "device's."),
	    QStringLiteral("shape"), QStringLiteral("auto"));
	parser.addOption(layout_option);
	QCommandLineOption tray_option(
	    QStringList() << QStringLiteral("tray"),
	    QStringLiteral("Start in the notification area with no window. Closing the window "
	               "hides it there either way; Quit ends it."));
	parser.addOption(tray_option);
	QCommandLineOption login_option(
	    QStringList() << QStringLiteral("login"),
	    QStringLiteral("For the desktop's autostart: wait up to a minute for netcfgd and a "
	               "notification area, then start in the tray. If either never appears, "
	               "exit without a window or a dialog."));
	parser.addOption(login_option);
#ifdef NETCFGD_QTTY
	/* Registered so the parser accepts them; `want_tui` has already read
	 * them, because the frontend is decided before an application exists. */
	QCommandLineOption tui_option(
	    QStringList() << QStringLiteral("tui"),
	    QStringLiteral("Render on the terminal instead of the desktop. The same "
	               "windows, drawn on a character grid."));
	parser.addOption(tui_option);
	QCommandLineOption gui_option(
	    QStringList() << QStringLiteral("gui"),
	    QStringLiteral("Force the desktop frontend even with no display."));
	parser.addOption(gui_option);
#endif
	parser.process(application);
	if (ncfg_layout_resolve(parser.value(layout_option)) == ncfg_layout::mobile) {
		application.installEventFilter(new ncfg_mobile_fit(&application));
	}

	/*
	 * **One to a desktop, where it is this machine's window** (10.1075): closed, it
	 * stays in the tray, and started again it comes back from there. One for another
	 * host or another socket is a window of its own, and ends when it is closed.
	 */
	qtkit_single_instance one(QStringLiteral("netcfgd-gui"));
	ncfg_main_window     *shown = nullptr;
	bool                  asked = false;
	bool                  stays = !parser.isSet(at_option) && !parser.isSet(socket_option) &&
	    qEnvironmentVariable("NETCFGD_GUI_SCREENSHOT").isEmpty();
#ifdef NETCFGD_QTTY
	stays = stays && !tui;
#endif
#ifdef Q_OS_ANDROID
	stays = false;
#endif
	if (stays) {
		const bool quiet = parser.isSet(tray_option) || parser.isSet(login_option) || qtkit_went_on();

		if (one.claim({}, !quiet) == qtkit_single_instance::outcome::another) {
			fprintf(stderr, "netcfgd-gui: one is running already%s\n",
			        quiet ? "" : one.handed_over() ? ", and shows its window"
			                                       : ", and does not answer");
			return 0;
		}
		one.on_asked([&shown, &asked](const QStringList &) {
			asked = true;
			if (shown) {
				shown->present();
			}
		});
	}

#ifdef Q_OS_ANDROID
	/* Closes the menu or the dialog that is open, a page of the window being ours to
	 * close (in_window.h), and leaves the program where none is. */
	const qtkit_back_key back(application, ncfg_close_in_window);
#endif

	ncfg_connection connection;
	QString error;

	/*
	 * **Started by the session, so nobody is watching.** `--tray` is for
	 * somebody at a prompt: a daemon that is not there gets a dialog, and a
	 * desktop with no notification area gets the window, because whoever
	 * typed the flag is there to read either. At login both would be wrong.
	 * A dialog at every login on a machine that does not run netcfgd teaches
	 * people to delete the package, and a window opening by itself is not a
	 * tray.
	 *
	 * So this waits, bounded, for the two things a tray needs -- the panel
	 * and netcfgd can each come up after the session starts its autostart
	 * entries -- and leaves quietly if either never does. Thirty looks two
	 * seconds apart.
	 */
	/* `--at` names another node, `--socket` this machine's daemon; both at
	 * once is two answers to "which machine", so it is refused. */
	if (parser.isSet(at_option) && parser.isSet(socket_option)) {
		fprintf(stderr, "netcfgd-gui: --at and --socket each say which machine; give one\n");
		return 2;
	}
	/* The host this window shows, on a phone: there is no machine of its own
	 * to configure, so pairing comes before anything else (10.720). */
	QString phone_host;
#ifdef Q_OS_ANDROID
	{
		const QString home = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
		QString       why;
		char          node_socket[1100];

		if (!ncfg_phone_host_start(QCoreApplication::applicationDirPath() +
		                               QStringLiteral("/libncfghost.so"),
		                           home, &application, &why) ||
		    !ncfg_fuzznet_user_socket(node_socket, sizeof(node_socket))) {
			ncfg_box(QMessageBox::Critical, nullptr, QStringLiteral("netcfgd"), why);
			return 1;
		}
		phone_host = ncfg_phone_host(QString::fromLocal8Bit(node_socket));
		if (phone_host.isEmpty()) {
			return 0;
		}
	}
#endif
	auto open_it = [&](QString *why) {
		if (!phone_host.isEmpty()) {
			return connection.open_at(phone_host, why);
		}
		return parser.isSet(at_option) ? connection.open_at(parser.value(at_option), why)
		                               : connection.open(parser.value(socket_option), why);
	};
	/* One that went on as the upgraded program (below) was behind its icon, and
	 * netcfgd may still be starting over from the same upgrade: as at a login,
	 * whatever words it was first started with. */
	bool login = parser.isSet(login_option) || qtkit_went_on();
	if (login) {
		bool reached = false;
		bool shelf = false;
		for (int look = 0; look < 30; look++) {
			reached = reached || open_it(&error);
			shelf = QSystemTrayIcon::isSystemTrayAvailable();
			/* Started from the menu meanwhile: somebody is there after all, and
			 * gets what they would have without this one in the way. */
			QCoreApplication::processEvents();
			login = !asked;
			if (!login || (reached && shelf)) {
				break;
			}
			QThread::sleep(2);
		}
		if (login && (!reached || !shelf)) {
			fprintf(stderr, "netcfgd-gui: %s, so there is no tray this session\n",
			        !reached ? qPrintable(QStringLiteral("netcfgd could not be reached (%1)")
			                                  .arg(error))
			                 : "this desktop has no notification area");
			return 0;
		}
	}
	/* **Retry rather than exit**, because the thing to do about this happens
	 * in another window. The dialog names the commands (the C layer's message
	 * does), and every one of them ends with netcfgd running -- so quitting
	 * here means the operator starts the daemon and then has to find this
	 * program again. Reported as "I always have to mess around to start it
	 * when NM is running", which is that round trip.
	 *
	 * A window with an empty table is still refused: it would say the machine
	 * has no interfaces, which is a different and much worse claim than
	 * "netcfgd could not be reached". So this loops on the dialog rather than
	 * opening the window unconnected.
	 *
	 * `Retry` is the default button, since somebody who has just read the
	 * message is about to act on it. Cancel is what closing the dialog does,
	 * so there is no way to dismiss it into a window that would lie. */
	while (!login && !open_it(&error)) {
		QMessageBox box(QMessageBox::Critical, QStringLiteral("netcfgd"), error,
		            QMessageBox::Retry | QMessageBox::Cancel);
		box.setDefaultButton(QMessageBox::Retry);
		if (ncfg_exec(&box) != QMessageBox::Retry) {
			return 1;
		}
	}

	/*
	 * **The tray is this machine's, on a connection of its own** (10.699).
	 * It sat in this machine's panel on the window's connection, and the
	 * window can move to another node: then the panel showed a router's
	 * state as this laptop's, and its menu -- join a network, leave one, set
	 * a profile -- acted on the router's radio. So it holds its own,
	 * opened on this machine's socket whatever the window is shown on; one
	 * that cannot be reached shows that, as a tray with no daemon does.
	 * Made before the window, so it outlives the tray the window owns.
	 */
	ncfg_connection here;
	if (parser.isSet(at_option) || !phone_host.isEmpty()) {
		(void)here.open(parser.value(socket_option), nullptr);
	} else {
		(void)here.open(connection.where(), nullptr);
	}

	ncfg_main_window window(&connection);

	/* Returns nullptr where the desktop has no status-notifier host, which is
	 * ordinary rather than an error: the window then behaves exactly as it did
	 * before this existed. */
	ncfg_tray *tray = ncfg_tray::create(&here, &window);
	const bool wanted_tray = (parser.isSet(tray_option) || login) && !asked;
	if (tray) {
		window.attach_tray(tray);
	} else if (login) {
		/* The area was there a moment ago and is not now. Still nobody to
		 * show a window to. */
		fputs("netcfgd-gui: the notification area went away, so there is no tray this "
		      "session\n",
		      stderr);
		return 0;
	} else if (wanted_tray) {
		/* Asked for something the desktop cannot give. Complained about on
		 * stderr and then carried on with a window, which is the daemon's own
		 * convention for a policy it cannot honour: say so loudly, do the
		 * safe thing, do not stop.
		 *
		 * Deliberately not a modal dialog. This is launched from a command
		 * line, the message is for whoever typed the flag, and a box that
		 * blocks startup until somebody clicks it is worse than the situation
		 * it is reporting -- especially on the machines with no tray, which
		 * are the ones most likely to have nobody sitting in front of them.
		 */
		fputs("netcfgd-gui: this desktop has no notification area, so --tray has "
		      "nothing to start in; showing the window instead\n",
		      stderr);
	}

	/* The X leaves the program in the tray where there is one, however it was
	 * started, as the other programs here do (the user, 2026-12-17): its Quit, or
	 * File's, ends it. With no tray nobody could reach it, so there it ends. */
	QApplication::setQuitOnLastWindowClosed(!(tray && (wanted_tray || stays)));
	shown = &window;

	/*
	 * **An upgrade is taken up without a new login** (10.1150). Behind its icon
	 * this ran the old file until the next one, whatever had been installed
	 * since. Only this machine's window, which is the one that stays in the
	 * tray, and only while netcfgd answers: the new one leaves where it does
	 * not, as at a login, and the icon would be gone. qtkit does nothing on
	 * Android, where `stays` is false too.
	 */
	if (tray && stays) {
		qtkit_go_on_as_upgraded(application, [&window]() {
			ncfg_connection look;

			return window.nothing_under_way() && look.open(QString(), nullptr);
		});
	}

	if (!tray || !wanted_tray) {
		window.show();
	}
#ifdef Q_OS_ANDROID
	/* After the window, over which Android asks whether it may (10.1169). */
	{
		char node_socket[1100];

		if (ncfg_fuzznet_user_socket(node_socket, sizeof(node_socket))) {
			ncfg_alarm_watch_open(QString::fromLocal8Bit(node_socket),
			                      QStandardPaths::writableLocation(QStandardPaths::AppDataLocation),
			                      &window);
		}
	}
#endif
	/*
	 * **The README's picture** (doc/screenshot/, `make screenshots`): the
	 * window at a fixed size, grabbed once the first refresh has drawn, and
	 * the program ends. An environment variable rather than an option, so it
	 * is not offered in `--help` to somebody looking for a way to use the
	 * program; tool/screenshot.sh is its one caller, under the offscreen
	 * platform against a daemon of demo interfaces.
	 */
	const QString screenshot = qEnvironmentVariable("NETCFGD_GUI_SCREENSHOT");
	if (!screenshot.isEmpty()) {
		window.resize(1000, 620);
		QTimer::singleShot(1500, &window, [&window, screenshot]() {
			const bool saved = window.grab().save(screenshot, "PNG");
			if (!saved) {
				fprintf(stderr, "netcfgd-gui: could not write %s\n", qPrintable(screenshot));
			}
			QApplication::exit(saved ? 0 : 1);
		});
	}
#ifdef NETCFGD_QTTY
	/* Qtty::exec drives the terminal backend and needs the top-level widget;
	 * QApplication::exec would run an event loop with nothing drawing. */
	if (tui)
		return Qtty::exec(application, window);
#endif
	return QApplication::exec();
}
