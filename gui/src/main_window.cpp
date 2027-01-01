/*
 * main_window.cpp -- the three tabs, and the two things beside them.
 */
#include "main_window.h"
#include "another_host_dialog.h"
#include "in_window.h"
#include "internet_strip.h"
#include "slow_dialog.h"
#include "visit_login.h"

/* C, as `ncfg_connection.h` includes `ncfg_client.h`: the client library's
 * headers carry no guards of their own. */
extern "C" {
#include "ncfg_fuzznet.h"
}

#include "access_view.h"
#include "dns_view.h"
#include "apply_dialog.h"
#include "links_view.h"
#include "devices_view.h"
#include "global_view.h"
#include "modems_view.h"
#include "stations_view.h"
#include "logins_view.h"
#include "fleet_view.h"
#include "leases_view.h"
#include "config_view.h"
#include "secrets_view.h"
#include "profiles_view.h"
#include "rules_view.h"
#include "firewall_view.h"
#include "host_lists_view.h"
#include "zones_view.h"
#include "switches_view.h"
#include "unifi_view.h"
#include "block_lists_view.h"
#include "dns_records_view.h"
#include "meshes_view.h"
#include "bluetooth_view.h"
#include "hooks_view.h"
#include "events_view.h"
#include "ncfg_connection.h"
#include "plan_view.h"
#include "tray.h"
#include "wifi_view.h"

#include "layout.h"
#include <qtkit/qtkit_button.h>
#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_wrapping_label.h>

#include <QAbstractSpinBox>
#include <QSocketNotifier>
#include <QApplication>
#include <QMenuBar>

/* `VERSION`, by gui.pro, as main.cpp has it. */
#if __has_include("version_stamp.h")
#include "version_stamp.h"
#endif
#ifndef NETCFGD_VERSION_TEXT
#define NETCFGD_VERSION_TEXT "(version not given to this build)"
#endif
#include <QMessageBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialog>
#include <QDir>
#include <QEvent>
#include <QLineEdit>
#include <QProcess>
#include <QStandardPaths>
#include <QSignalBlocker>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>
#include <QStatusBar>
#include <QTabWidget>
#include <QPointer>
#include <QThreadPool>
#include <QTimer>
#include <QToolBar>
#include <QToolButton>
#include <QKeyEvent>
#include <QVBoxLayout>
#include <QWidget>
#include <QLoggingCategory>

#include <memory>

#ifndef Q_OS_ANDROID
#include <unistd.h>
#endif

namespace {
/* What the window decided as it ran: a read skipped, an answer dropped. */
Q_LOGGING_CATEGORY(window_log, "netcfgd.gui.window", QtInfoMsg)
}

/* How long a sentence stands in the status line before a count takes it. */
static const int STATUS_HELD = 15000;

ncfg_main_window::ncfg_main_window(ncfg_connection *connection, QWidget *parent)
    : QMainWindow(parent), connection(connection)
{
	setWindowTitle(QStringLiteral("netcfgd"));

	auto *central = new QWidget(this);
	auto *layout = new QVBoxLayout(central);

	/* Which machine this is, on screen and not in a menu. A client that can
	 * configure a router across the room must never leave the operator
	 * unsure whose network they are about to change. Above the tabs, so it
	 * is true of every one of them. */
	/* The host's key wraps inside itself on a phone, and is copied whole (10.990). */
	auto *host_line = new qtkit_wrapping_label(central);
	host_line->offer_copy();
	where = host_line;
	layout->addWidget(where);

	/* What keeps the machine from the internet, under its name and above every
	 * tab, and out of the way where nothing does (10.1151, 10.1152). */
	internet = new ncfg_internet_strip(connection, central);
	layout->addWidget(internet);

	/* Each level asks the page in front alone for its height (10.1109). */
	tabs = new qtkit_tabs(central);

	/* **Three groups, and the split is the question an operator arrives
	 * with.** Thirteen tabs in one row was the cost of a tab per fundamental
	 * thing, and that rule was right while controls were still missing: one
	 * that is absent cannot be found by anybody, while one in the wrong tab
	 * can. Now that nothing is invisible, the row is a list to read rather
	 * than a place to look.
	 *
	 *   machine        what this machine has, and what it is doing with it
	 *   configuration  what it has been told to do
	 *   changes        what is about to happen, and what already did
	 *
	 * Nested tabs rather than a sidebar, because the second level is where
	 * the tabs already were: an operator who knew where `dns` was still finds
	 * it in two clicks, and nothing had to be renamed. */
	machine = new qtkit_tabs(tabs);
	configuration = new qtkit_tabs(tabs);
	changes = new qtkit_tabs(tabs);

	links = new ncfg_links_view(connection, machine);
	devices = new ncfg_devices_view(connection, machine);
	wifi = new ncfg_wifi_view(connection, machine);
	modems = new ncfg_modems_view(connection, machine);
	stations = new ncfg_stations_view(connection, machine);
	leases = new ncfg_leases_view(connection, machine);
	bluetooth = new ncfg_bluetooth_view(connection, machine);
	/* **`links`, not `devices`, and the rename is the model's own vocabulary.**
	 * This tab has always shown `ncfg_client_links()` -- interface, kind,
	 * state, network, addresses -- while a `device` in the document is the
	 * other thing entirely: hardware identity, mtu, mac policy, regulatory
	 * domain, which backend drives a radio. A device is what has to exist
	 * before a link can; a link is where the networking is configured. The
	 * GUI had one list wearing the other noun, and no view of devices at all.
	 */
	machine->addTab(links, QStringLiteral("links"));
	/* **Beside `links`, and after it.** A device is what has to exist before a
	 * link can, so an operator meets the link first and comes here when the
	 * hardware under it is the question -- an MTU, a MAC, what drives a radio,
	 * whether netcfgd manages the card at all. Those keys have been the
	 * model's since 0155 and no window could write one until 0250. */
	machine->addTab(devices, QStringLiteral("devices"));
	machine->addTab(wifi, QStringLiteral("wifi"));
	/* Straight after wifi, where the access points are configured: who is on
	 * one is the question an operator has the moment it is up. */
	machine->addTab(stations, QStringLiteral("stations"));
	/* Beside the stations: who is on the LAN, by the address they were
	 * given rather than the radio they joined (0303). */
	machine->addTab(leases, QStringLiteral("leases"));
	/* Beside wifi: a modem is the other way this machine reaches a network,
	 * and an operator looking for one looks where the radios are. */
	machine->addTab(modems, QStringLiteral("modems"));
	machine->addTab(bluetooth, QStringLiteral("bluetooth"));

	global = new ncfg_global_view(connection, configuration);
	access = new ncfg_access_view(connection, configuration);
	dns = new ncfg_dns_view(connection, configuration);
	profiles = new ncfg_profiles_view(connection, configuration);
	rules = new ncfg_rules_view(connection, configuration);
	firewall = new ncfg_firewall_view(connection, configuration);
	host_lists = new ncfg_host_lists_view(connection, configuration);
	zones = new ncfg_zones_view(connection, configuration);
	dns_records = new ncfg_dns_records_view(connection, configuration);
	meshes = new ncfg_meshes_view(connection, configuration);
	hooks = new ncfg_hooks_view(connection, configuration);
	secrets = new ncfg_secrets_view(connection, configuration);
	config = new ncfg_config_view(connection, configuration);
	/* `global` first because it is the frame the rest sit in, and `access`
	 * immediately after it because the two are one subject seen twice:
	 * `global` shows the control tiers read-only and `access` is where they
	 * are edited. Apart, an operator reads a policy on one tab and hunts for
	 * where to change it on another. */
	configuration->addTab(global, QStringLiteral("global"));
	configuration->addTab(access, QStringLiteral("access"));
	/* Early rather than last. It used to be last on the argument that it is
	 * the one tab still useful while every other says no -- which is a reason
	 * to make it *findable*, and burying it at the end of a row of thirteen
	 * was the opposite of that. */
	configuration->addTab(dns, QStringLiteral("dns"));
	configuration->addTab(profiles, QStringLiteral("profiles"));
	configuration->addTab(rules, QStringLiteral("rules"));
	/* Beside the routing rules: both decide what happens to a packet, and
	 * an operator looking for one looks where the other is. */
	configuration->addTab(firewall, QStringLiteral("firewall"));
	/* Beside the firewall the zones compile into (10.929). */
	configuration->addTab(zones, QStringLiteral("zones"));
	configuration->addTab(host_lists, QStringLiteral("host lists"));
	configuration->addTab(dns_records, QStringLiteral("dns records"));
	configuration->addTab(meshes, QStringLiteral("mesh"));
	/* The other machines this host sets (10.1123): a switch that cannot run
	 * netcfgd, over SNMP, and a UniFi controller, over its API. Beside the
	 * mesh, the other thing here that reaches beyond this machine's links. */
	switches = new ncfg_switches_view(connection, configuration);
	unifi = new ncfg_unifi_view(connection, configuration);
	configuration->addTab(switches, tr("switches"));
	configuration->addTab(unifi, tr("unifi"));
	connect(switches, &ncfg_switches_view::reported, this, &ncfg_main_window::note);
	connect(switches, &ncfg_switches_view::changed, this, &ncfg_main_window::reload);
	connect(unifi, &ncfg_unifi_view::reported, this, &ncfg_main_window::note);
	connect(unifi, &ncfg_unifi_view::changed, this, &ncfg_main_window::reload);
	configuration->addTab(hooks, QStringLiteral("hooks"));
	configuration->addTab(secrets, QStringLiteral("secrets"));
	/* Beside the credentials this machine presents: the ones presented to it,
	 * by the people on an access point that takes logins (10.954). */
	logins = new ncfg_logins_view(connection, configuration);
	configuration->addTab(logins, QStringLiteral("logins"));
	/* Last, and unlike `dns` that is not a place to be buried: this is the
	 * input every other tab on this level is a rendering of, so a reader
	 * arrives here after asking "where is that set" somewhere else. The tabs
	 * before it answer that question one subject at a time; this one answers
	 * it by naming the file. */
	configuration->addTab(config, QStringLiteral("files"));
	/* On a phone the pages of rows that flow scroll (10.1144): each asked for
	 * more than the window has, and with the keyboard up far more. */
	if (ncfg_layout_is_mobile()) {
		for (QWidget *page : std::initializer_list<QWidget *> { wifi, global, access, dns, firewall }) {
			ncfg_page_scrolls(page);
		}
	}

	plan = new ncfg_plan_view(connection, changes);
	events = new ncfg_events_view(connection, changes);
	/* The plan before the events: one is what would happen and the other is
	 * what did, and that is the order they are wanted in. */
	changes->addTab(plan, QStringLiteral("plan"));
	changes->addTab(events, QStringLiteral("events"));

	tabs->addTab(machine, QStringLiteral("machine"));
	tabs->addTab(configuration, QStringLiteral("configuration"));
	tabs->addTab(changes, QStringLiteral("changes"));
	layout->addWidget(tabs);

	connect(links, &ncfg_links_view::reported, this, &ncfg_main_window::note);
	connect(devices, &ncfg_devices_view::reported, this, &ncfg_main_window::note);
	connect(modems, &ncfg_modems_view::reported, this, &ncfg_main_window::note);
	connect(stations, &ncfg_stations_view::reported, this, &ncfg_main_window::note);
	connect(leases, &ncfg_leases_view::reported, this, &ncfg_main_window::note);
	connect(leases, &ncfg_leases_view::changed, this, &ncfg_main_window::reload);
	connect(global, &ncfg_global_view::reported, this, &ncfg_main_window::note);
	connect(secrets, &ncfg_secrets_view::reported, this, &ncfg_main_window::note);
	connect(logins, &ncfg_logins_view::reported, this, &ncfg_main_window::note);
	connect(config, &ncfg_config_view::reported, this, &ncfg_main_window::note);
	/* A removed drop-in changes the document, so whatever is showing a plan
	 * is stale -- the same signal the devices tab raises after an edit. */
	connect(config, &ncfg_config_view::changed, this, &ncfg_main_window::refresh);
	connect(global, &ncfg_global_view::changed, this, &ncfg_main_window::reload);
	connect(profiles, &ncfg_profiles_view::reported, this, &ncfg_main_window::note);
	connect(rules, &ncfg_rules_view::reported, this, &ncfg_main_window::note);
	/* A rule written is a document changed, so whatever is showing a plan is
	 * stale. 0257 gave the view the signal and left this line out, which is
	 * the whole of the defect: the editor worked and the plan tab went on
	 * describing the configuration from before it. */
	connect(rules, &ncfg_rules_view::changed, this, &ncfg_main_window::reload);
	connect(firewall, &ncfg_firewall_view::reported, this, &ncfg_main_window::note);
	connect(firewall, &ncfg_firewall_view::changed, this, &ncfg_main_window::reload);
	connect(host_lists, &ncfg_host_lists_view::reported, this, &ncfg_main_window::note);
	connect(host_lists, &ncfg_host_lists_view::changed, this, &ncfg_main_window::reload);
	connect(zones, &ncfg_zones_view::reported, this, &ncfg_main_window::note);
	connect(zones, &ncfg_zones_view::changed, this, &ncfg_main_window::reload);
	connect(dns_records, &ncfg_dns_records_view::reported, this, &ncfg_main_window::note);
	connect(dns_records, &ncfg_dns_records_view::changed, this, &ncfg_main_window::reload);
	block_lists = new ncfg_block_lists_view(connection, configuration);
	configuration->addTab(block_lists, QStringLiteral("block lists"));
	connect(block_lists, &ncfg_block_lists_view::reported, this, &ncfg_main_window::note);
	connect(block_lists, &ncfg_block_lists_view::changed, this, &ncfg_main_window::reload);
	connect(meshes, &ncfg_meshes_view::reported, this, &ncfg_main_window::note);
	connect(meshes, &ncfg_meshes_view::changed, this, &ncfg_main_window::reload);
	connect(bluetooth, &ncfg_bluetooth_view::reported, this, &ncfg_main_window::note);
	connect(bluetooth, &ncfg_bluetooth_view::changed, this, &ncfg_main_window::reload);
	connect(hooks, &ncfg_hooks_view::reported, this, &ncfg_main_window::note);
	connect(hooks, &ncfg_hooks_view::changed, this, &ncfg_main_window::reload);
	connect(profiles, &ncfg_profiles_view::changed, this, &ncfg_main_window::reload);
	connect(links, &ncfg_links_view::changed, this, &ncfg_main_window::reload);
	connect(devices, &ncfg_devices_view::changed, this, &ncfg_main_window::reload);
	connect(wifi, &ncfg_wifi_view::reported, this, &ncfg_main_window::note);
	connect(wifi, &ncfg_wifi_view::changed, this, &ncfg_main_window::reload);
	connect(access, &ncfg_access_view::reported, this, &ncfg_main_window::note);
	connect(access, &ncfg_access_view::changed, this, &ncfg_main_window::reload);
	connect(dns, &ncfg_dns_view::reported, this, &ncfg_main_window::note);
	connect(dns, &ncfg_dns_view::changed, this, &ncfg_main_window::reload);
	connect(plan, &ncfg_plan_view::reported, this, &ncfg_main_window::note);
	connect(events, &ncfg_events_view::reported, this, &ncfg_main_window::note);
	/* Every level, not just the outer one: switching from `rules` to `secrets`
	 * never touches the outer widget, and a pane that refreshed only when the
	 * *group* changed would be stale exactly when somebody went looking at
	 * it. */
	for (QTabWidget *level : { tabs, machine, configuration, changes }) {
		connect(level, &QTabWidget::currentChanged, this, &ncfg_main_window::tab_changed);
	}

	setCentralWidget(central);
	qApp->installEventFilter(this);

	/* **Not the platform's menu bar** on Android (10.1143): Qt hands a native
	 * one to the activity rather than drawing it, and nothing there showed it.
	 * qtkit_start() keeps every bar in its window there (10.1145); hidden
	 * below, and the overflow button holds its menus.
	 * Should the bar ever be shown on a phone, its menus open as sheets there. */
	qtkit_route_menu_bar(menuBar());
#ifndef Q_OS_ANDROID
	/* The X leaves it in the tray (10.1075), so ending it is said somewhere. */
	QMenu *file = menuBar()->addMenu(QStringLiteral("&File"));
	QAction *quit = file->addAction(QStringLiteral("&Quit"), qApp, &QApplication::quit);
	quit->setShortcut(QKeySequence::Quit);
#endif

	/*
	 * **Help, holding About**, where hydra, beerssh and fuzzypickles keep it:
	 * the window says what it is and who wrote it, as `--version` does. The
	 * address is escaped because `QMessageBox::about` reads rich text and
	 * drops `<...>` it does not know -- the half of the line a reader acts on.
	 */
	QMenu *help = menuBar()->addMenu(QStringLiteral("&Help"));
	/* The question a person arrives with, answered at any time (10.1152): the
	 * strip is there only while something is seen broken. */
	help->addAction(tr("Why is there no &internet?"), internet, &ncfg_internet_strip::explain);
	help->addAction(tr("Why is the internet &slow?"), this, [this]() {
		ncfg_slow_dialog dialog(this->connection, this);
		ncfg_exec(&dialog);
	});
	help->addAction(QStringLiteral("&About netcfgd"), this, [this]() {
		ncfg_about(this, QStringLiteral("About netcfgd"),
		    QStringLiteral("<p><b>netcfgd</b> %1</p>"
		                   "<p>A client for netcfgd: what the machine is doing, what "
		                   "would change and why, and nothing changed without the plan "
		                   "shown first.</p><p>%2</p>")
		        .arg(QStringLiteral(NETCFGD_VERSION_TEXT).toHtmlEscaped(),
		            QStringLiteral("Copyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>")
		                .toHtmlEscaped()));
	});

	/*
	 * **The menu bar's menus, on a phone** (10.1143): the mobile layout shows no
	 * menu bar, so what is in it -- About, and on a Linux machine in that layout
	 * Quit -- is one menu behind an overflow button at the tab row's end, opened
	 * as a sheet, and by the Menu key. The same actions, so nothing is said
	 * twice; the window holds them too, since a hidden bar's shortcuts are not
	 * matched. A desktop's window is as it was.
	 */
	if (ncfg_layout_is_mobile()) {
		overflow = new QMenu(this);
		overflow->setObjectName(QStringLiteral("overflow_menu"));
		for (QAction *entry : menuBar()->actions()) {
			if (!entry->menu()) {
				continue;
			}
			if (!overflow->isEmpty()) {
				overflow->addSeparator();
			}
			overflow->addActions(entry->menu()->actions());
			addActions(entry->menu()->actions());
		}
		menuBar()->setVisible(false);
		/* At the end of the row of tabs, where a phone's overflow button is:
		 * the toolbar has no room left on a phone, and Qt put a button at its
		 * end out of sight behind its own arrow. The window asks for less than
		 * with the menu bar shown, 614 pixels against 617 (10.1136). */
		/* qtkit's three dots, drawn, a finger's size and named for a screen
		 * reader, opening the menu as a sheet on a phone. The rows of tabs are
		 * a finger's high and their arrows a finger's wide by qtkit's touch
		 * sizes, which the mobile fit asks for (10.1149): the button stands in
		 * the outer row, and in one 30 high it hung over the upper half of the
		 * configuration's arrows (10.1145). */
		overflow_button = qtkit_overflow_button(overflow, tabs);
		overflow_button->setObjectName(QStringLiteral("overflow"));
		overflow_button->setIconSize(QSize(24, 24));
		tabs->setCornerWidget(overflow_button, Qt::TopRightCorner);
		/* **The rows of tabs make way for the keyboard** (10.1150), and the
		 * toolbar and the status line below: it leaves 372 pixels, and they
		 * kept some 170 of them. The line that says whose machine this is
		 * stays, and so does a dialog's heading, which says it too and is the
		 * one way out of it. */
		for (QTabWidget *level : { tabs, machine, configuration, changes }) {
			qtkit_make_way(level->tabBar());
		}
		qtkit_make_way(overflow_button);
	}

	auto *tools = addToolBar(QStringLiteral("main"));
	/* **Which node, chosen here** (10.699): this machine first, then the
	 * estate's other members as this user's host lists them -- by whole
	 * key, as `where()` names them, since that is what tells them apart. A
	 * user with no node sees this machine alone. */
	nodes = new qtkit_combo_box(tools);
	nodes->setObjectName(QStringLiteral("hosts"));
	/* It has no label beside it, so a screen reader is told what it is. */
	nodes->setAccessibleName(QStringLiteral("Machine"));
	nodes->setToolTip(QStringLiteral("Which machine this window shows and changes"));
	if (ncfg_device_has_local()) {
		nodes->addItem(QStringLiteral("this machine"), QString());
	}
	for (const QString &key : estate_members()) {
		nodes->addItem(key, key);
	}
	if (!connection->node().isEmpty()) {
		int shown = nodes->findData(connection->node());

		if (shown < 0) {
			nodes->addItem(connection->node(), connection->node());
			shown = nodes->count() - 1;
		}
		nodes->setCurrentIndex(shown);
	}
	connect(nodes, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
	        &ncfg_main_window::node_chosen);
	/* **Only where there is a fleet** (10.710): somebody with one machine and
	 * no estate is the person this window is for, and an empty tab about
	 * nodes would be one more thing to not understand. */
	if (nodes->count() > (ncfg_device_has_local() ? 1 : 0)) {
		/* **A phone's list is its own node's** (10.1129): the phone is a host of
		 * the estate, and fuzznet's hold, switch and settings are asked of it.
		 * A desktop's person holds a machine through root's netcfgd instead. */
		QString own_node;
#ifdef Q_OS_ANDROID
		char own_socket[1100];

		if (ncfg_fuzznet_user_socket(own_socket, sizeof(own_socket))) {
			own_node = QString::fromUtf8(own_socket);
		}
#endif
		fleet = new ncfg_fleet_view([this]() {
			/* **What the last look found** (10.1110), not a look of its own:
			 * that asked fuzznet on the window's thread, up to 4 s a time
			 * while a round waited on a machine that is off. The looks run
			 * off it (10.1104), and one that finds the estate changed asks the
			 * fleet a round. */
			QStringList found = members_seen;
			const QString here = this->connection->node();

			/* The host this window is on, estate or not: a paired machine
			 * need not be in one, and it is the one being looked at. */
			if (!here.isEmpty() && !found.contains(here)) {
				found.append(here);
			}
			for (const QString &key : found) {
				if (nodes->findData(key) < 0) {
					nodes->addItem(key, key);
				}
			}
			return found;
		}, tabs, own_node);
		connect(fleet, &ncfg_fleet_view::reported, this, &ncfg_main_window::note);
		connect(fleet, &ncfg_fleet_view::opened, this, [this](const QString &key) {
			const int index = nodes->findData(key);

			if (index >= 0) {
				nodes->setCurrentIndex(index);
				if (this->connection->node() == key) {
					tabs->setCurrentWidget(machine);
				}
			}
		});
		/* **A person chooses a machine by what it is called.** The box listed
		 * keys, so somebody with two paired routers picked between two strings
		 * of hex while the tab beside it knew their names. The name is only what
		 * that host says of itself and two hosts can share one, so the start of
		 * the key stays beside it, and the line above the tabs keeps the whole
		 * key: that one says whose network the window changes (`where`). */
		connect(fleet, &ncfg_fleet_view::named, this, &ncfg_main_window::call_host);
		/* **Until each has said its name.** A host is asked once a round, and
		 * one that was away for the first stayed 64 digits in the box until
		 * somebody opened the tab. Bounded: one that is gone for good is. */
		connect(fleet, &ncfg_fleet_view::finished_round, this, [this, tries = 0]() mutable {
			bool nameless = false;

			for (int at = 0; at < nodes->count(); at++) {
				nameless = nameless || (!nodes->itemData(at).toString().isEmpty() &&
				                        nodes->itemText(at) == nodes->itemData(at).toString());
			}
			if (nameless && tries++ < 20) {
				QTimer::singleShot(15000, fleet, &ncfg_fleet_view::refresh);
			}
		});
		/* Once, without waiting for the tab to be opened: the box is in front
		 * from the start. The tab keeps its own rounds after that. */
		QTimer::singleShot(0, fleet, &ncfg_fleet_view::refresh);
		/* **A machine that joins later is told of, not looked for** (10.1046).
		 * Rounds ran only when the tab was opened and while a name was
		 * missing, so funklapthai, joined with the window open, stayed out of
		 * the tab and the box until somebody switched tabs (2026-12-15). The
		 * user's own host says when its estate changes -- `event estate`, a
		 * member's record applied among them -- and the window asks then. */
		members_seen = estate_members();
		members_seen.sort();
		hold_estate_events();
		/* Its join field under the machines, which the keyboard covered on a
		 * phone (10.1144). */
		if (ncfg_layout_is_mobile()) {
			ncfg_page_scrolls(fleet);
		}
		tabs->addTab(fleet, QStringLiteral("fleet"));
	}
	tools->addWidget(nodes);
	/* **This machine is the default, a host elsewhere the unusual case, and so
	 * only this much of the window** (10.735). A phone has its first screen. */
	{
		join_button = new QPushButton(QStringLiteral("Another host..."), tools);
		join_button->setObjectName(QStringLiteral("join_host"));
		join_button->setToolTip(QStringLiteral(
		    "Manage a machine elsewhere, by the code `ncfg pair` shows on it or the one its "
		    "owner gave you."));
		connect(join_button, &QPushButton::clicked, this, &ncfg_main_window::join_host);
		tools->addWidget(join_button);
	}
	/* A phone that went visiting from its first screen: the visit is this
	 * window's from here, its end said and its leaving done. Not a desktop's,
	 * where `--at` may be a visit that `ncfg visit` holds in a terminal. */
	if (!ncfg_device_has_local() && !connection->node().isEmpty()) {
		static char keys[NCFG_VISIT_MAX][NCFG_FUZZNET_KEY_TEXT];
		char        socket[1100];
		char        ignored[NCFG_ERROR_MAX];
		size_t      count = 0;

		if (ncfg_fuzznet_user_socket(socket, sizeof(socket)) &&
		    ncfg_fuzznet_visits(socket, keys, NCFG_VISIT_MAX, &count, ignored, sizeof(ignored))) {
			for (size_t at = 0; at < count; at++) {
				if (connection->node() == QLatin1String(keys[at])) {
					auto *visit = new ncfg_visit_login(this);

					look_after(visit);
					visit->watch(connection->node());
				}
			}
		}
	}
	auto *refresh_button = new QPushButton(QStringLiteral("Refresh"), tools);
	connect(refresh_button, &QPushButton::clicked, this, &ncfg_main_window::refresh);
	tools->addWidget(refresh_button);
	/* The button says "Apply..." with the ellipsis the platform uses for "this
	 * opens something first", because that is the promise: it shows the plan
	 * and applies nothing until somebody has read it. */
	auto *apply_button = new QPushButton(QStringLiteral("Apply..."), tools);
	connect(apply_button, &QPushButton::clicked, this, &ncfg_main_window::open_apply);
	tools->addWidget(apply_button);

	/*
	 * Do not offer what will be refused. gui/project.md sec 4 asks for exactly
	 * this: a connection holding `view` should not have an apply button
	 * whose first effect is a refusal.
	 *
	 * Asked once, at startup, because it cannot change for a connection -- the
	 * peer credentials are fixed when the socket is opened, and re-asking would
	 * suggest otherwise.
	 *
	 * A daemon that answers nothing leaves the button enabled. That is the safe
	 * direction here and it is worth saying why, because the instinct is the
	 * other one: being refused produces a sentence naming the tier that was
	 * needed, which the window shows, and a disabled button produces silence.
	 * Guessing "not allowed" against an older daemon would make this client
	 * useless on it.
	 */
	const ncfg_tiers_t held = connection->tiers();
	const bool asked = held.view || held.laptop || held.root;
	if (asked && !held.root) {
		apply_button->setEnabled(false);
		apply_button->setToolTip(QStringLiteral(
		    "This connection does not hold the `admin` control tier, so netcfgd "
		    "would refuse an apply from it."));
	}

	/* Long enough that a bring-up settles into one refresh, short enough that
	 * a table is not visibly behind the events list beside it. */
	settle = new QTimer(this);
	settle->setSingleShot(true);
	settle->setInterval(400);
	connect(settle, &QTimer::timeout, this, &ncfg_main_window::refresh);
	connect(events, &ncfg_events_view::moved, this, &ncfg_main_window::moved);
	/* **Another node has no event stream** (0312, 10.698), so nothing would
	 * tell the views it moved: they are refreshed on a timer instead, often
	 * enough to follow a change made from this window, seldom enough that a
	 * call across the estate each time is not a load on the node. Started
	 * and stopped as the window moves between nodes (`follow_node`). */
	poll = new QTimer(this);
	poll->setInterval(5000);
	connect(poll, &QTimer::timeout, this, &ncfg_main_window::poll_node);
	home_socket = connection->node().isEmpty() ? connection->where() : QString();
	/* Here, after the timer exists: the node box above is built first, and
	 * following the node from there touched a timer not yet made. */
	follow_node();

	status = new QLabel(this);
	/* Wrapped, for the wifi tab's reason (10.781): a long refusal here was
	 * the window's minimum width, and a status line is where the daemon's
	 * sentences land. A taller bar for a moment beats a window off-screen. */
	status->setWordWrap(true);
	statusBar()->addWidget(status, 1);
	if (ncfg_layout_is_mobile()) {
		qtkit_make_way(tools);
		/* A refusal is not missed by it: every one follows a button, which
		 * takes the focus, and the keyboard goes. */
		qtkit_make_way(statusBar());
	}

	resize(880, 560);

	where->setText(QStringLiteral("netcfgd at %1").arg(connection->where()));
	/* **Each pane read once at start** (10.1122): the pane in front is read by
	 * tab_changed() below, and asked here as well its read went out twice --
	 * the second queued behind the first, 2.4 to 4 s more on a phone whose
	 * radio dozes. The others are read here so that they are ready. */
	QWidget *const front = current_pane();
	if (front != links) {
		links->refresh();
	}
	if (front != devices) {
		devices->refresh();
	}
	if (front != plan) {
		plan->refresh();
	}
	/* Subscribed from the start rather than when the tab is first opened: an
	 * event that arrived while somebody was looking at the devices table is
	 * exactly the one they will want to find when they go looking for why it
	 * changed. */
	events->refresh();
	tab_changed();
}

void ncfg_main_window::present()
{
	/* Out of minimised without dropping maximised, which showNormal() does. */
	show();
	setWindowState((windowState() & ~Qt::WindowMinimized) | Qt::WindowActive);
	raise();
	activateWindow();
}

bool ncfg_main_window::nothing_under_way() const
{
	const char *what = nullptr;

	if (!findChildren<ncfg_visit_login *>().isEmpty()) {
		what = "a visit to another machine, which would be left";
	} else if (!findChildren<QProcess *>().isEmpty() || (fleet && fleet->machine_tree()->busy())) {
		what = "something asked of ncfg that has not answered";
	} else if (tray && tray->joining()) {
		what = "a network being joined";
	} else {
		/* Qt's own word: typed since the program last set it. Not a number
		 * field's, which keeps it where what is read back is what was typed. */
		for (const QLineEdit *field : findChildren<QLineEdit *>()) {
			if (field->isModified() && !field->text().isEmpty() &&
			    !qobject_cast<const QAbstractSpinBox *>(field->parentWidget())) {
				what = "a field written in and not saved";
				break;
			}
		}
	}
	if (what) {
		qCDebug(window_log, "under way: %s", what);
	}
	return what == nullptr;
}

void ncfg_main_window::attach_tray(ncfg_tray *adopted)
{
	tray = adopted;
	connect(tray, &ncfg_tray::window_requested, this, &ncfg_main_window::present);
	/* A network the configuration does not name yet: the wifi tab is where
	 * one is added, so that is the pane shown rather than whichever was last
	 * in front. */
	connect(tray, &ncfg_tray::wifi_requested, this, [this]() {
		tabs->setCurrentWidget(machine);
		machine->setCurrentWidget(wifi);
		present();
	});
	connect(tray, &ncfg_tray::quit_requested, this, []() { QApplication::quit(); });
	/* The tray changed the machine, so the tabs are stale. Same path an event
	 * takes, so there is one answer to "something moved". */
	connect(tray, &ncfg_tray::changed, this, &ncfg_main_window::reload);
}

void ncfg_main_window::closeEvent(QCloseEvent *event)
{
	/* Not at a logout, which a window that stays would hold up. */
	if (tray && !QApplication::quitOnLastWindowClosed() && !qApp->isSavingSession()) {
		hide();
		event->ignore();
		return;
	}
	QMainWindow::closeEvent(event);
}

/* The estate's other members, as this user's host lists them; none for a
 * user with no node. */
/*
 * The user's own host's events, held for the window's life (10.1046): `estate`
 * and `member` say the estate changed, and `visit` that a visit began or ended
 * (fuzznet sec 1835, 10.1047), which is when the machines are asked again. Eventually consistent rather than polled: what a host's journal
 * takes in from its peers, a join among it, reaches the window in the event
 * that applied it. A dropped stream is held again a few seconds on, and
 * between the two a Refresh still looks; where this user has no host of its
 * own (a client of root's node, 0314), fuzznet passes only netcfgd's own
 * events, and the tab and Refresh are what look.
 */
void ncfg_main_window::hold_estate_events()
{
#ifndef Q_OS_ANDROID
	char why[NCFG_ERROR_MAX];
	const int fd = ncfg_fuzznet_user_events_hold(why, sizeof(why));

	if (fd < 0) {
		QTimer::singleShot(estate_retry_ms, this, &ncfg_main_window::hold_estate_events);
		estate_retry_ms = qMin(estate_retry_ms * 2, 60000);
		return;
	}
	estate_retry_ms = 5000;
	estate_fd = fd;
	estate_heard.clear();
	estate_events = new QSocketNotifier(fd, QSocketNotifier::Read, this);
	connect(estate_events, &QSocketNotifier::activated, this, [this]() {
		char          chunk[512];
		const ssize_t got = ::read(estate_fd, chunk, sizeof(chunk));

		if (got <= 0) {
			/* The host went away or dropped this subscriber (fuzznet sec
			 * 609): held again, and a look meanwhile, for what was missed. */
			estate_events->setEnabled(false);
			estate_events->deleteLater();
			estate_events = nullptr;
			::close(estate_fd);
			estate_fd = -1;
			look_for_members();
			QTimer::singleShot(estate_retry_ms, this, &ncfg_main_window::hold_estate_events);
			return;
		}
		estate_heard.append(chunk, static_cast<int>(got));
		int end;
		bool changed = false;
		while ((end = estate_heard.indexOf('\n')) >= 0) {
			const QByteArray line = estate_heard.left(end);
			estate_heard.remove(0, end + 1);
			changed = changed || line.startsWith("event estate ") ||
			          line.startsWith("event member ") || line.startsWith("event visit ");
		}
		if (changed) {
			look_for_members();
		}
	});
	/* What changed while nothing held the stream. */
	look_for_members();
#endif
}

/*
 * **What the estate is, in two halves** (10.1104): the asking, which may wait --
 * a node in a round that waits on a machine that is off says so for up to 3 s,
 * and each ask looks again for 4 s -- and what it comes to, which touches the
 * client's own record of whose host is whose and so stays on the window's
 * thread. A look made on every tab switch on that thread froze the window for
 * seconds at a time while a machine of the estate was asleep (2026-12-23).
 */
struct ncfg_estate_answers {
	QList<QByteArray> own;
	bool              own_answered = false;
	QList<QByteArray> through_root;
	bool              root_answered = false;
	QList<QByteArray> visits;
	/* Whether the person's own host was to be held first, and was. */
	bool              holding = false;
	bool              started = false;
};

namespace {

/* Settled once, on the window's thread: the person's own host held, and whether
 * root's node beside the default socket is asked too. */
bool       estate_started = false;
QByteArray estate_root_run;
#ifndef Q_OS_ANDROID
bool       estate_looked = false;
#endif
/* As last listed through root's node: one busy round is no reason for the others
 * to leave the list. */
QStringList estate_listed;

QList<QByteArray> as_keys(char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t count)
{
	QList<QByteArray> out;

	for (size_t at = 0; at < count; at++) {
		out << QByteArray(keys[at]);
	}
	return out;
}

/* The asks alone, and nothing shared: safe off the window's thread. HOLDING
 * holds the person's own host first, which may start it and wait up to 5 s for
 * it to answer (0314). */
ncfg_estate_answers ask_estate(const QByteArray &root_run, bool holding)
{
	static thread_local char keys[256][NCFG_FUZZNET_KEY_TEXT];
	char                     socket[1100];
	char                     ignored[NCFG_ERROR_MAX];
	size_t                   count = 0;
	ncfg_estate_answers      answers;

	answers.holding = holding;
	if (holding) {
		answers.started =
		    ncfg_fuzznet_user_host(NCFG_FUZZNET_HOST_USE, ignored, sizeof(ignored)) != 0;
	}

	if (ncfg_fuzznet_user_socket(socket, sizeof(socket)) &&
	    ncfg_fuzznet_members(socket, keys, 256u, &count, ignored, sizeof(ignored))) {
		answers.own_answered = true;
		answers.own = as_keys(keys, count);
	}
	if (!root_run.isEmpty() &&
	    ncfg_fuzznet_root_members(root_run.constData(), keys, 256u, &count, ignored,
	                              sizeof(ignored))) {
		answers.root_answered = true;
		answers.through_root = as_keys(keys, count);
	}
	/* **And the machines this person is visiting** (10.1047): outside the
	 * estate, reached by the visit their own host holds, which `ncfg --at`
	 * already finds. */
	if (ncfg_fuzznet_user_socket(socket, sizeof(socket)) &&
	    ncfg_fuzznet_visits(socket, keys, 256u, &count, ignored, sizeof(ignored))) {
		answers.visits = as_keys(keys, count);
	}
	return answers;
}

/* Held for as long as this window runs, by a person who has joined something
 * (0314): their daemon is what knows, and it stops with the last client. Asked
 * by the look; what it came to is kept here, on the window's thread. */
bool own_host_wanted()
{
	return !estate_started && estate_root_run.isEmpty();
}

void own_host_held(const ncfg_estate_answers &answers)
{
	if (answers.holding && answers.started && !estate_started) {
		estate_started = true;
		qCInfo(window_log, "this person's own host is held for as long as the window runs");
	}
}

/*
 * Whether root's node is asked too, decided once and on the window's thread. One
 * with no host of their own is a client of this machine (0314): the estate as
 * root's node lists it, and another host reached through that node, judged by
 * their grant there (10.1023). **So is one whose host is in no estate**, as
 * whoever only visits elsewhere has (10.1049); for them only where a node of
 * root's answers. Decided once, beside the default socket, `$NCFG_RUN_DIR`'s
 * where that is set. Says whether it was decided just now.
 */
bool decide_root(const ncfg_estate_answers &answers)
{
#ifndef Q_OS_ANDROID
	const bool own = !answers.own.isEmpty();

	if (estate_root_run.isEmpty() && !own && !estate_looked &&
	    (estate_started || !ncfg_fuzznet_user_joined())) {
		const char *local = ncfg_client_default_socket();
		char        run[512];

		estate_looked = true;
		if (local && ncfg_fuzznet_run_dir_of(local, run, sizeof(run)) &&
		    ncfg_fuzznet_at_through_root(run, estate_started ? 1 : 0)) {
			estate_root_run = QByteArray(run);
			return true;
		}
	}
#else
	(void)answers;
#endif
	return false;
}

/* What the answers come to, on the window's thread: the client told which hosts
 * are reached by the person's own, and the list. */
QStringList apply_estate(const ncfg_estate_answers &answers)
{
	QStringList found;

	for (const QByteArray &key : answers.own) {
		ncfg_fuzznet_at_by_own(key.constData());
		found << QString::fromUtf8(key);
	}
	if (!estate_root_run.isEmpty()) {
		if (answers.root_answered) {
			estate_listed.clear();
			for (const QByteArray &key : answers.through_root) {
				estate_listed << QString::fromUtf8(key);
			}
		}
		for (const QString &key : std::as_const(estate_listed)) {
			if (!found.contains(key)) {
				found << key;
			}
		}
	}
	for (const QByteArray &key : answers.visits) {
		const QString text = QString::fromUtf8(key);

		ncfg_fuzznet_at_by_own(key.constData());
		if (!found.contains(text)) {
			found << text;
		}
	}
	return found;
}

}

/* A machine joined or left: the box learns it and the fleet asks a round.
 * Membership is a local question; the round, which asks every machine, runs
 * only when the answer moved, and the fleet keeps one asked during a round. */
void ncfg_main_window::look_for_members()
{
	if (!fleet) {
		return;
	}
	/* **Off the window's thread** (10.1104): one look at a time, and one more
	 * after it where somebody asked meanwhile. */
	if (members_asking) {
		members_again = true;
		return;
	}
	members_asking = true;
	/* The hold too (10.1109): a host that is started is waited for, up to 5 s. */
	const bool                 holding = own_host_wanted();
	const QByteArray           root_run = estate_root_run;
	QPointer<ncfg_main_window> window(this);
	QThreadPool::globalInstance()->start([window, root_run, holding]() {
		const ncfg_estate_answers answers = ask_estate(root_run, holding);

		QMetaObject::invokeMethod(qApp, [window, answers]() {
			if (window) {
				window->members_answered(answers);
			}
		}, Qt::QueuedConnection);
	});
}

void ncfg_main_window::members_answered(const ncfg_estate_answers &answers)
{
	members_asking = false;
	own_host_held(answers);
	/* Decided just now: root's node is asked too, by the next look. */
	if (decide_root(answers)) {
		members_again = true;
	}
	if (members_again) {
		members_again = false;
		QTimer::singleShot(0, this, &ncfg_main_window::look_for_members);
	}
	QStringList now = apply_estate(answers);
	now.sort();
	if (now == members_seen) {
		return;
	}
	members_seen = now;
	for (const QString &key : now) {
		if (nodes->findData(key) < 0) {
			nodes->addItem(key, key);
		}
	}
	fleet->refresh();
}

QStringList ncfg_main_window::estate_members()
{
	ncfg_estate_answers answers;

	answers = ask_estate(estate_root_run, own_host_wanted());
	own_host_held(answers);
	if (decide_root(answers)) {
		answers = ask_estate(estate_root_run, false);
	}
	return apply_estate(answers);
}

/* What a node's events cursor said, read off the window's thread (10.1109). */
struct ncfg_node_cursor_answer {
	bool        answered = false;
	size_t      next = 0;
	size_t      first = 0;
	QStringList subjects;
	QString     error;
};

void ncfg_main_window::poll_node()
{
	char             socket[1100];
	const QByteArray key = connection->node().toUtf8();

	if (key.isEmpty()) {
		return;
	}
	/* **One read at a time**: across the estate a read waits up to 8 s, longer
	 * than the tick, and the next tick asks again. */
	if (node_polling) {
		qCDebug(window_log, "the node's events cursor is still being read; this tick is skipped");
		return;
	}
	/* Which socket reaches the node is the client's shared record: decided here. */
	if (!ncfg_fuzznet_at_socket_for(key.constData(), socket, sizeof(socket))) {
		node_cursor_answered(key, follow_count, ncfg_node_cursor_answer());
		return;
	}
	const QByteArray socket_path(socket);
	const size_t     from = cursor_known ? node_cursor : (size_t)-1 / 2u;
	const unsigned   following = follow_count;
	QPointer<ncfg_main_window> window(this);

	node_polling = true;
	/* **Off the window's thread** (10.1109): a read across the estate waits on
	 * the node for up to 8 s, and every 5 s the window waited with it. */
	QThreadPool::globalInstance()->start([window, key, socket_path, from, following]() {
		std::unique_ptr<char[][NCFG_FUZZNET_SUBJECT_TEXT]> subjects(
		    new char[64][NCFG_FUZZNET_SUBJECT_TEXT]);
		char                    err[NCFG_ERROR_MAX];
		size_t                  count = 0;
		ncfg_node_cursor_answer answer;

		answer.answered = ncfg_fuzznet_events_at(socket_path.constData(), key.constData(), from,
		                                         &answer.next, &answer.first, subjects.get(), 64u,
		                                         &count, err, sizeof(err)) != 0;
		if (answer.answered) {
			for (size_t at = 0; at < count; at++) {
				answer.subjects << QString::fromUtf8(subjects[at]);
			}
		} else {
			answer.error = QString::fromUtf8(err);
		}
		QMetaObject::invokeMethod(qApp, [window, key, following, answer]() {
			if (window) {
				window->node_cursor_answered(key, following, answer);
			}
		}, Qt::QueuedConnection);
	});
}

void ncfg_main_window::node_cursor_answered(const QByteArray &key, unsigned following,
                                            const ncfg_node_cursor_answer &answer)
{
	node_polling = false;
	/* Another node, or this one followed again, since it was asked: its cursor
	 * is not this one's. */
	if (following != follow_count || key != connection->node().toUtf8()) {
		qCDebug(window_log,
		        "the events cursor of node %s came after the window moved on; dropped",
		        key.left(16).constData());
		return;
	}
	if (!answer.answered) {
		/* No cursor to read: refresh on the old clock rather than never. */
		qCDebug(window_log, "the events cursor of node %s could not be read: %s",
		        key.left(16).constData(), qUtf8Printable(answer.error));
		if (++blind_ticks >= 3) {
			blind_ticks = 0;
			refresh();
		}
		return;
	}
	blind_ticks = 0;
	if (!cursor_known) {
		/* Where the node is now; what came before was shown when opened. */
		cursor_known = true;
		node_cursor = answer.next;
		return;
	}
	const bool moved = !answer.subjects.isEmpty() || answer.first > node_cursor ||
	                   answer.next < node_cursor;
	for (const QString &subject : answer.subjects) {
		events->from_node(subject.startsWith(QLatin1String("net-")) ? subject.mid(4) : subject);
	}
	node_cursor = answer.next;
	if (moved) {
		refresh();
	}
}

/*
 * **Before the window is gone.** A running QProcess is this object's child, so it
 * dies in ~QObject, after this class has; it says `finished` as it goes, and that
 * would run a handler on what is left. Closing the window during an `ncfg join`, which waits minutes,
 * is all it takes.
 */
ncfg_main_window::~ncfg_main_window()
{
	for (QProcess *running : findChildren<QProcess *>(Qt::FindDirectChildrenOnly)) {
		running->disconnect(this);
	}
}

void ncfg_main_window::follow_node()
{
	/* A cursor is one node's: a new node is read from where it is now. */
	cursor_known = false;
	blind_ticks = 0;
	/* A read still out is the old node's, or the old visit's: its answer is dropped. */
	follow_count++;
	if (connection->node().isEmpty()) {
		poll->stop();
	} else if (!poll->isActive()) {
		poll->start();
	}
}

void ncfg_main_window::join_host()
{
	ncfg_another_host_dialog dialog(this);

	ncfg_visit_login::known(&dialog, [&dialog](const QList<ncfg_visited_t> &machines) {
		dialog.set_known(machines);
	});
	if (ncfg_exec(&dialog) != QDialog::Accepted || dialog.where().isEmpty()) {
		return;
	}
	if (dialog.visits()) {
		visit_host(dialog.where(), dialog.login_name(), dialog.password());
	} else if (ncfg_device_has_local()) {
		join_estate(dialog.where());
	} else {
		/* Its first screen is where a phone joins, and it joins once. */
		hold_status(tr("that code joins a phone to somebody's machines, and this one has been "
		               "set up: start over to join others"));
	}
}

/* Straight to the status line, here and below: `note` hears only the pane in
 * front, and these are none. */
void ncfg_main_window::join_estate(const QString &code)
{
	/* `ncfg join`, not the window's own copy of it: it starts this user's host,
	 * asks, and waits out the host's answer, which is minutes at the most. */
	auto *join = new QProcess(this);

	join_button->setEnabled(false);
	status->setText(QStringLiteral("asking that host"));
	connect(join, &QProcess::finished, this, [this, join](int code_out, QProcess::ExitStatus) {
		const QString key = QString::fromUtf8(join->readAllStandardOutput()).trimmed();
		const QString why = QString::fromUtf8(join->readAllStandardError()).trimmed();

		join->deleteLater();
		join_button->setEnabled(true);
		if (code_out != 0 || key.isEmpty()) {
			hold_status(QStringLiteral("that host did not let this user in: %1").arg(why));
			return;
		}
		go_by_own_host(key);
	});
	connect(join, &QProcess::errorOccurred, this, [this, join](QProcess::ProcessError failed) {
		if (failed == QProcess::FailedToStart) {
			join->deleteLater();
			join_button->setEnabled(true);
			hold_status(QStringLiteral("could not run ncfg to join that host"));
		}
	});
	join->start(QStringLiteral("ncfg"), {QStringLiteral("join"), code});
}

/* A machine this person's own host is the way to, in the box and chosen. */
void ncfg_main_window::go_by_own_host(const QString &key)
{
	ncfg_fuzznet_at_by_own(key.toLatin1().constData());
	if (nodes->findData(key) < 0) {
		nodes->addItem(key, key);
	}
	nodes->setCurrentIndex(nodes->findData(key));
	/* What it is called, which the fleet tab asks of every host, and there is no
	 * such tab for somebody in no estate. */
	if (!fleet) {
		auto *asked = new QProcess(this);

		connect(asked, &QProcess::finished, this, [this, asked, key](int, QProcess::ExitStatus) {
			const QString host = QJsonDocument::fromJson(asked->readAllStandardOutput()).object()
			                         .value(QStringLiteral("hostname")).toString();

			asked->deleteLater();
			if (!host.isEmpty()) {
				call_host(key, host);
			}
		});
		connect(asked, &QProcess::errorOccurred, asked, [asked](QProcess::ProcessError failed) {
			if (failed == QProcess::FailedToStart) {
				asked->deleteLater();
			}
		});
		asked->start(QStringLiteral("ncfg"), {QStringLiteral("status"), QStringLiteral("--at"), key,
		                                      QStringLiteral("--json")});
	}
}

void ncfg_main_window::call_host(const QString &key, const QString &host)
{
	const int index = nodes->findData(key);

	if (index >= 0) {
		nodes->setItemText(index, QStringLiteral("%1 (%2)").arg(host, key.left(16)));
		name_window();
	}
}

/* Logged in at a machine that is none of this person's (10.1049), until it ends
 * or the window closes: `ncfg_visit_login` is the visit, and this window's. */
void ncfg_main_window::visit_host(const QString &where_to, const QString &name,
    const QString &password)
{
	auto *visit = new ncfg_visit_login(this);

	join_button->setEnabled(false);
	status->setText(tr("logging in to that machine"));
	connect(visit, &ncfg_visit_login::in, this, [this](const QString &key) {
		join_button->setEnabled(true);
		go_by_own_host(key);
	});
	connect(visit, &ncfg_visit_login::failed, this, [this, visit](const QString &why) {
		visit->deleteLater();
		join_button->setEnabled(true);
		hold_status(tr("not logged in: %1").arg(why));
	});
	look_after(visit);
	visit->begin(where_to, name, password);
}

void ncfg_main_window::look_after(ncfg_visit_login *visit)
{
	connect(visit, &ncfg_visit_login::over, this, [this, visit](const QString &key,
	                                                           const QString &why) {
		visit->deleteLater();
		visit_over(key);
		hold_status(tr("no longer logged in there: %1").arg(why));
	});
}

/* Back to this machine if the one that ended was in front, and it is out of the
 * box, where choosing it would only fail. One of the estate's stays. */
void ncfg_main_window::visit_over(const QString &key)
{
	const int at = key.isEmpty() ? -1 : nodes->findData(key);

	/* A phone has no machine of its own to go back to, so it stays with the
	 * sentence beside it, and "Another host..." is how it goes there again. */
	if (at <= 0 || !ncfg_device_has_local() || estate_members().contains(key)) {
		return;
	}
	const bool           front = nodes->currentIndex() == at;
	const QSignalBlocker quiet(nodes);

	/* **Not by choosing this machine in the box**: where its own daemon does not
	 * answer that goes back to the host before, which is the one that ended,
	 * and the box then falls to whichever is next to it. This machine is where
	 * the window is now, answering or not. */
	if (front) {
		nodes->setCurrentIndex(0);
	}
	nodes->removeItem(at);
	members_seen.removeAll(key);
	if (front) {
		(void)connection->open(home_socket, nullptr);
		follow_node();
		said_until.invalidate();
		refresh();
	}
}

void ncfg_main_window::node_chosen(int index)
{
	const QString key = nodes->itemData(index).toString();
	const QString was_node = connection->node();
	const QString was_socket = was_node.isEmpty() ? connection->where() : QString();
	QString       error;
	QString       failed;
	bool          opened = key.isEmpty() ? connection->open(home_socket, &error)
	                                     : connection->open_at(key, &error);

	/* **Back to where it was, on a failure**, rather than a window left
	 * unconnected that still looks as if it moved. */
	if (!opened) {
		failed = QStringLiteral("could not reach %1: %2")
		             .arg(key.isEmpty() ? QStringLiteral("this machine") : key, error);
		if (was_node.isEmpty()) {
			(void)connection->open(was_socket, nullptr);
		} else {
			(void)connection->open_at(was_node, nullptr);
		}
		const QSignalBlocker quiet(nodes);
		nodes->setCurrentIndex(qMax(0, nodes->findData(was_node)));
	}
	follow_node();
	said_until.invalidate();
	refresh();
	/* After, as a new machine ends what was held; and not by `note`, which hears only the
	 * pane in front. */
	if (!failed.isEmpty()) {
		hold_status(failed);
	}
}

/* What the host this window is on calls itself, or the start of its key; empty
 * on this machine. */
QString ncfg_main_window::host_shown() const
{
	const QString key = connection->node();
	const int     index = nodes ? nodes->findData(key) : -1;

	if (key.isEmpty()) {
		return QString();
	}
	if (index >= 0 && nodes->itemText(index) != key) {
		return nodes->itemText(index).section(QStringLiteral(" ("), 0, 0);
	}
	return key.left(16);
}

void ncfg_main_window::name_window()
{
	const QString host = host_shown();

	setWindowTitle(host.isEmpty() ? QStringLiteral("netcfgd")
	                              : QStringLiteral("netcfgd: %1").arg(host));
}

void ncfg_main_window::open_overflow()
{
	if (!overflow) {
		return;
	}
	/* Under the button's right edge, where a phone's overflow menu opens; a
	 * sheet on a phone, Qt's menu in a Linux machine's mobile layout. */
	QWidget     *under = overflow_button && overflow_button->isVisible() ? overflow_button
	                                                                     : static_cast<QWidget *>(this);
	const QPoint at = under->mapToGlobal(
	    QPoint(under->width() - overflow->sizeHint().width(), under == this ? 0 : under->height()));

	qCInfo(window_log) << "the overflow menu opened, its" << overflow->actions().size()
	                   << "entries the menu bar's";
	qtkit_popup_menu(overflow, this, at);
}

/*
 * **The Menu key opens the overflow menu** (10.1143), where nothing the key
 * reached took it: a list's row has its own menu by it (qtkit_list), and a
 * dialog shown as a page, or a sheet already open, is left alone. A desktop's
 * window has the menu bar, and the key's context menu as before. With menus
 * in the window qtkit's button takes the key first (qtkit_overflow_button);
 * this is for a Linux machine's `--layout mobile`, where qtkit's does not.
 */
void ncfg_main_window::keyPressEvent(QKeyEvent *event)
{
	if (overflow && event->key() == Qt::Key_Menu && event->modifiers() == Qt::NoModifier) {
		for (QWidget *at = QApplication::focusWidget(); at && at != this; at = at->parentWidget()) {
			if (qobject_cast<QDialog *>(at)) {
				qCInfo(window_log) << "the Menu key left to a dialog shown as a page:"
				                   << at->objectName();
				QMainWindow::keyPressEvent(event);
				return;
			}
		}
		if (qtkit_open_sheet()) {
			qCInfo(window_log) << "the Menu key left to the sheet already open";
			QMainWindow::keyPressEvent(event);
			return;
		}
		event->accept();
		open_overflow();
		return;
	}
	QMainWindow::keyPressEvent(event);
}

/*
 * **Every dialog says whose it is.** Three machines have an `eth0` each, and
 * `interface: eth0` was the whole title of the window that changes one of them.
 * Here rather than in the twenty that set a title, so the next one has it too.
 */
bool ncfg_main_window::eventFilter(QObject *watched, QEvent *event)
{
	if (event->type() == QEvent::Show && !connection->node().isEmpty()) {
		auto *dialog = qobject_cast<QDialog *>(watched);

		if (dialog && dialog->objectName() != QLatin1String("settle_wait")) {
			const QString mark = QStringLiteral(" -- on %1").arg(host_shown());

			if (!dialog->windowTitle().endsWith(mark)) {
				dialog->setWindowTitle(dialog->windowTitle() + mark);
			}
		}
	}
	return QMainWindow::eventFilter(watched, event);
}

void ncfg_main_window::refresh()
{
	/* Whatever asked, the machine may have moved: every pane is to be read again. */
	machine_moved++;
	read_front();
}

void ncfg_main_window::read_front()
{
	/*
	 * **Before anything is asked.** netcfgd is restarted by every package
	 * upgrade, which closes this socket; without this the window reports an
	 * error from every view it draws until somebody starts it again, which is
	 * indistinguishable from the program being broken. Costs a connect only
	 * where the socket actually died.
	 */
	connection->reopen_if_broken();
	where->setText(QStringLiteral("netcfgd at %1").arg(connection->where()));
	name_window();

	if (tray) {
		tray->refresh();
	}
	internet->refresh();

	/* **Whichever tab is in front**, the estate is asked for its members:
	 * a machine that joined reached neither the box nor the fleet tab from
	 * any other tab's Refresh (2026-12-15). */
	look_for_members();

	QWidget *current = current_pane();
	if (current == links) {
		links->refresh();
	} else if (current == devices) {
		devices->refresh();
	} else if (current == wifi) {
		/* Re-reads the radios and what they are doing. Never scans: a scan
		 * blocks for seconds and a refresh button is not consent to that. */
		wifi->refresh();
	} else if (current == stations) {
		stations->refresh();
	} else if (current == leases) {
		leases->refresh();
	} else if (fleet && current == fleet) {
		fleet->refresh();
	} else if (current == modems) {
		modems->refresh();
	} else if (current == global) {
		global->refresh();
	} else if (current == secrets) {
		secrets->refresh();
	} else if (current == logins) {
		logins->refresh();
	} else if (current == config) {
		config->refresh();
	} else if (current == profiles) {
		profiles->refresh();
	} else if (current == rules) {
		rules->refresh();
	} else if (current == firewall) {
		firewall->refresh();
	} else if (current == host_lists) {
		host_lists->refresh();
	} else if (current == zones) {
		zones->refresh();
	} else if (current == switches) {
		switches->refresh();
	} else if (current == unifi) {
		unifi->refresh();
	} else if (current == dns_records) {
		dns_records->refresh();
	} else if (current == block_lists) {
		block_lists->refresh();
	} else if (current == meshes) {
		meshes->refresh();
	} else if (current == bluetooth) {
		bluetooth->refresh();
	} else if (current == hooks) {
		hooks->refresh();
	} else if (current == dns) {
		dns->refresh();
	} else if (current == access) {
		access->refresh();
	} else if (current == plan) {
		plan->refresh();
	} else if (current == events) {
		events->refresh();
	}
	if (!panes_clock.isValid()) {
		panes_clock.start();
	}
	panes_read.insert(current, { machine_moved, panes_clock.elapsed() });
}

void ncfg_main_window::reload()
{
	machine_moved++;
	links->refresh();
	devices->refresh();
	plan->refresh();
	/* **The tray too, which this did not do.** `reload` is the path a
	 * configuration change takes -- the profiles view emits `changed` into it
	 * when an operator switches profile -- and the tray's menu carries a
	 * checkmark saying which profile is in use. Without this the mark stayed on
	 * the old one until something unrelated moved: the daemon's event stream
	 * starts a 400ms settle timer that calls `refresh`, which does rebuild the
	 * tray, so a switch that reconciles something heals itself and a switch
	 * that reconciles nothing does not.
	 *
	 * The other direction was already right: the tray's own `choose_profile`
	 * refreshes itself before emitting `changed`. This is the same value with
	 * two consumers where only one was wired.
	 *
	 * No loop: `ncfg_tray::refresh` rebuilds the menu and emits nothing. */
	if (tray) {
		tray->refresh();
	}
	tab_changed();
}

void ncfg_main_window::open_apply()
{
	ncfg_apply_dialog dialog(connection, this);

	/* Both tables describe the machine before the apply, and a confirm or a
	 * revert changes it again -- so this is connected rather than done once
	 * after exec(), which would leave the window stale for as long as the
	 * dialog stayed open. */
	connect(&dialog, &ncfg_apply_dialog::changed, this, &ncfg_main_window::reload);
	ncfg_exec(&dialog);
}

void ncfg_main_window::note(const QString &summary)
{
	auto *from = qobject_cast<QWidget *>(sender());

	if (!from) {
		return;
	}
	summaries.insert(from, summary);

	/* Only the tab in front of the operator gets the status bar. The events
	 * pane reports on every event that arrives, and without this it would
	 * overwrite the devices count seconds after anybody read it.
	 *
	 * The *leaf*, not the group: comparing against the outer widget would
	 * match nothing at all now, and every pane's summary would be dropped. */
	if (from == current_pane()) {
		say_status(summary);
	}
}

/*
 * **What came of an act stays long enough to read.** Every pane says what it did
 * and then reads itself again, and the count that says -- `no firewall
 * configured` -- took the line at once: a refused change looked like a button
 * that does nothing. So a count waits while a sentence is up, and takes the line
 * after it; another sentence does not wait.
 */
void ncfg_main_window::say_status(const QString &text)
{
	const bool sentence = text.size() > 60;

	if (!sentence && said_until.isValid() && said_until.elapsed() < STATUS_HELD) {
		return;
	}
	if (!sentence) {
		status->setText(text);
		said_until.invalidate();
		return;
	}
	hold_status(text);
}

/* What came of going to another machine, however short: the panes read it again at the
 * same time, and their counts came after it and took the line (10.1204). */
void ncfg_main_window::hold_status(const QString &text)
{
	status->setText(text);
	said_until.start();
	QTimer::singleShot(STATUS_HELD, status, [this]() {
		if (said_until.isValid() && said_until.elapsed() >= STATUS_HELD - 50) {
			said_until.invalidate();
			status->setText(summaries.value(current_pane()));
		}
	});
}

QWidget *ncfg_main_window::current_pane() const
{
	QWidget *current = tabs->currentWidget();
	/* One level down: an outer tab holds a group and a group draws nothing.
	 * `qobject_cast` rather than assuming, so a future tab that is a pane in
	 * its own right still answers for itself. */
	if (auto *group = qobject_cast<QTabWidget *>(current)) {
		return group->currentWidget();
	}
	return current;
}

void ncfg_main_window::tab_changed()
{
	/* `reload` comes here too, after every save, and what the save came to is
	 * still to be read then. */
	if (shown_pane != current_pane() || !said_until.isValid()) {
		said_until.invalidate();
		status->setText(summaries.value(current_pane()));
	}
	shown_pane = current_pane();
	/* And ask again for the tab now in front of the operator. Without this a
	 * pane that went stale while another was showing stays stale until the
	 * next event, and "the tab I am looking at is current" is the property
	 * worth having.
	 *
	 * **Unless nothing can have moved since it was read** (10.1109): read
	 * since the last event, change or Refresh, and less than PANE_FRESH_MS
	 * ago. Every read is a round trip, through fuzznet to another machine
	 * where the window is on one, and switching back to a tab just seen
	 * waited for it all again. The clock bounds what moves without saying. */
	const auto read = panes_read.constFind(shown_pane);
	if (read != panes_read.constEnd() && read->moved == machine_moved &&
	    panes_clock.elapsed() - read->at < PANE_FRESH_MS) {
		qCDebug(window_log,
		        "the pane in front was read %lld ms ago and nothing has moved since; not read again",
		        (long long)(panes_clock.elapsed() - read->at));
		return;
	}
	read_front();
}

void ncfg_main_window::moved()
{
	/* Restarted, not started: a link coming up produces a run of events, and
	 * refreshing per event would make the client's cost scale with the
	 * kernel's chattiness -- which is the reason the daemon's own loop
	 * collapses a burst into one pass. */
	settle->start();
}
