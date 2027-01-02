/*
 * tray.cpp -- the tray applet described in tray.h.
 */
#include "tray.h"
#include "vpn_sign_in.h"
#include "portal_words.h"

#include "add_network_dialog.h"
#include "join_network.h"
#include "ncfg_connection.h"

/* C, and its headers carry no guards of their own (main_window.cpp). */
extern "C" {
#include "ncfg_fuzznet.h"
}

#include <QAction>
#include <QIcon>
#include <QActionGroup>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QSystemTrayIcon>
#include <QCoreApplication>
#include <QPointer>
#include <QThreadPool>
#include <QTimer>
#include <QUrl>

#include <cstdlib>
#include <vector>

/*
 * An icon, drawn rather than shipped.
 *
 * The theme's own `network-wireless` is used where the desktop has one, so
 * that netcfgd looks like everything else on the panel. Where it does not --
 * a bare window manager, a minimal image, the offscreen platform -- the
 * fallback is painted here.
 *
 * Painted and not a file because this tree ships no image assets and adding
 * the first one means a resource system, an install rule and a licence
 * question for a drawing nobody will look at closely. Three arcs and a dot is
 * what a wifi indicator is.
 */
QIcon ncfg_tray::painted_icon(ncfg_reach reach)
{
	QPixmap pixmap(22, 22);
	pixmap.fill(Qt::transparent);

	QPainter painter(&pixmap);
	painter.setRenderHint(QPainter::Antialiasing, true);
	/* Grey when there is nothing, amber when the machine is configured but
	 * has nowhere to send traffic, green when it has. The middle one is the
	 * state this icon used to draw as connected, and it is the one an
	 * operator most needs to see: a radio that joined a network and never
	 * got a usable route looks identical to a working one from every other
	 * angle. A colour of its own would be wrong on half the panels it lands
	 * on, so these stay close to the conventional three. */
	QColor ink(0x88, 0x88, 0x88);
	if (reach == ncfg_reach::routed) {
		ink = QColor(0x33, 0x99, 0x33);
	} else if (reach == ncfg_reach::local) {
		ink = QColor(0xcc, 0x88, 0x22);
	}
	QPen pen(ink);
	pen.setWidth(2);
	painter.setPen(pen);

	for (int arc = 0; arc < 3; arc++) {
		const int inset = 3 + arc * 4;
		const int size = 22 - inset * 2;
		painter.drawArc(inset, inset + 2, size, size, 30 * 16, 120 * 16);
	}
	painter.setBrush(pen.color());
	painter.drawEllipse(9, 15, 4, 4);
	painter.end();

	return QIcon(pixmap);
}

QIcon ncfg_tray::state_icon(ncfg_reach reach)
{
	QString name = QStringLiteral("network-offline");
	if (reach == ncfg_reach::routed) {
		name = QStringLiteral("network-wireless");
	} else if (reach == ncfg_reach::local) {
		/* The themed name for "joined, not usable". Falls through to the
		 * painted icon on a theme without it, which is the common case and
		 * why the painted one carries three colours of its own. */
		name = QStringLiteral("network-wireless-acquiring");
	}
	const QIcon themed = QIcon::fromTheme(name);
	return themed.isNull() ? painted_icon(reach) : themed;
}

ncfg_tray *ncfg_tray::create(ncfg_connection *connection, QObject *parent)
{
	if (!QSystemTrayIcon::isSystemTrayAvailable()) {
		return nullptr;
	}
	return new ncfg_tray(connection, parent);
}

ncfg_tray::ncfg_tray(ncfg_connection *connection, QObject *parent)
    : QObject(parent), connection(connection), read(connection, this, "tray")
{
	menu = new QMenu();

	/* The state is the first thing in the menu and is not clickable: a menu
	 * whose first entry is a fact reads better than a tooltip nobody hovers
	 * for, and making it an action would invite a click that does nothing. */
	state_action = menu->addAction(QStringLiteral("netcfgd"));
	state_action->setEnabled(false);
	menu->addSeparator();

	/* A captive portal in the way (10.1029): the one thing to do about it is
	 * sign in, so it is the first entry while it stands. */
	sign_in_action = menu->addAction(ncfg_portal_words::sign_in());
	sign_in_action->setVisible(false);
	connect(sign_in_action, &QAction::triggered, this, [this]() {
		if (!sign_in_url.isEmpty()) {
			(void)ncfg_portal_words::open(sign_in_url);
		}
	});

	QAction *show = menu->addAction(QStringLiteral("Show window"));
	connect(show, &QAction::triggered, this, &ncfg_tray::window_requested);

	/* Above `Disconnect`, because joining is what most people open this menu
	 * for. Rebuilt on every refresh, as the profile submenu is. */
	join_menu = menu->addMenu(QStringLiteral("Connect to"));

	disconnect_action = menu->addAction(QStringLiteral("Disconnect wifi"));
	connect(disconnect_action, &QAction::triggered, this, &ncfg_tray::disconnect_radio);
	switch_action = menu->addAction(tr("Turn Wi-Fi off"));
	switch_action->setObjectName(QStringLiteral("tray_wifi_switch"));
	switch_action->setVisible(false);
	connect(switch_action, &QAction::triggered, this, &ncfg_tray::switch_wifi);

	/* Under the wifi, since that is when somebody turns one on (10.978). */
	vpn_menu = menu->addMenu(QStringLiteral("VPN"));
	vpn_menu->menuAction()->setVisible(false);

	/* Empty until the first refresh fills it. A submenu rather than a flat
	 * list: a machine may have several profiles and they would otherwise
	 * crowd out the two entries somebody opens this menu for. */
	profile_menu = menu->addMenu(QStringLiteral("Profile"));
	/* Each profile's tooltip says what choosing it does (10.1040); a menu
	 * shows none unless asked to. */
	profile_menu->setToolTipsVisible(true);

	menu->addSeparator();
	QAction *quit = menu->addAction(QStringLiteral("Quit"));
	connect(quit, &QAction::triggered, this, &ncfg_tray::quit_requested);

	icon = new QSystemTrayIcon(this);
	icon->setContextMenu(menu);
	icon->setIcon(state_icon(ncfg_reach::offline));
	connect(icon, &QSystemTrayIcon::activated, this,
	    [this](QSystemTrayIcon::ActivationReason reason) { activated(reason); });
	icon->show();

	refresh();
}

QStringList ncfg_tray::alarm_notices(const QByteArray &answer, QSet<QString> *known, bool first)
{
	QStringList             said;
	const QList<QByteArray> words = answer.simplified().split(' ');

	if (words.size() < 4 || words[0] != "ok") {
		return said;
	}
	for (int at = 4; at < words.size(); at++) {
		const QList<QByteArray> field = words[at].split(',');

		if (field.size() != 6 || field[0].size() != 16 || field[4] != "0" ||
		    (field[2] != "error" && field[2] != "critical")) {
			continue;
		}
		/* Its raising, by when: raised again, it is news again. */
		const QString key = QString::fromLatin1(field[0] + ',' + field[1] + ',' + field[3]);
		if (known->contains(key)) {
			continue;
		}
		known->insert(key);
		if (!first) {
			char      text[512];
			const long n = ncfg_fuzznet_unescape(field[5].constData(), (size_t)field[5].size(),
			                                     text, sizeof(text) - 1u);

			text[n > 0 ? n : 0] = '\0';
			said << QStringLiteral("%1: %2 %3: %4")
			            .arg(QString::fromLatin1(field[0]), QString::fromLatin1(field[2]),
			                 QString::fromLatin1(field[1]), QString::fromUtf8(text));
		}
	}
	return said;
}

/* What a refresh of the tray read, off the window's thread (10.1110). */
struct ncfg_tray_read {
	bool                    profiles_ok = false;
	QList<ncfg_profile_row> profiles;
	QString                 chosen;
	QString                 profiles_error;
	bool                    links_ok = false;
	QList<ncfg_link_row>    links;
	QString                 error;
	QString                 radio;
	bool                    status_ok = false;
	ncfg_wifi_status_row    status;
	bool                    connectivity_ok = false;
	ncfg_connectivity_row   state;
	QList<ncfg_device_row>  devices;
};

void ncfg_tray::refresh()
{
	/* **Its own connection, so it reopens its own** (10.699): the window's
	 * refresh reopens the window's, which may be another node's, and the
	 * tray is always this machine's. */
	connection->reopen_if_broken();

#ifndef Q_OS_ANDROID
	/* **What has gone wrong on the estate's machines** (10.1028), through
	 * root's node beside this machine's socket, at most every 30 s: an alarm
	 * nobody is shown is one nobody acts on. */
	/* **Off the window's thread** (10.1104): root's node in a round that waits on
	 * a machine that is off answers late, and the tab switch that came here
	 * waited with it. */
	if (!alarms_asking && connection->node().isEmpty() &&
	    (!alarms_last.isValid() || alarms_last.secsTo(QDateTime::currentDateTime()) >= 30)) {
		const QByteArray where = connection->where().toUtf8();
		QPointer<ncfg_tray> tray(this);

		alarms_last = QDateTime::currentDateTime();
		alarms_asking = true;
		QThreadPool::globalInstance()->start([tray, where]() {
			QList<QByteArray> pages;
			bool              busy = false;
			bool              whole = false;
			char              run[512];
			char              answer[4096];
			char              err[256];

			/* Every page: a machine with much wrong has the worst of it on any of them. */
			for (int from = 0, page = 0;
			     page < 64 && ncfg_fuzznet_run_dir_of(where.constData(), run, sizeof(run)); page++) {
				const QByteArray args = "list " + QByteArray::number(from);

				if (!ncfg_fuzznet_root_call(run, "alarms", args.constData(), answer, sizeof(answer), err,
				                            sizeof(err))) {
					break;
				}
				const QList<QByteArray> head = QByteArray(answer).simplified().split(' ');

				if (head.size() < 4 || head[0] != "ok") {
					busy = head[0] == "busy";
					break;
				}
				pages << QByteArray(answer);
				from += head[2].toInt();
				if (head[3] != "1" || head[2].toInt() <= 0) {
					whole = true;
					break;
				}
			}
			QMetaObject::invokeMethod(qApp, [tray, pages, busy, whole]() {
				if (tray) {
					tray->alarms_answered(pages, busy, whole);
				}
			}, Qt::QueuedConnection);
		});
	}
#endif

	/* Off the window's thread (10.1110): every refresh of the window comes
	 * here, and five reads of a daemon that answers slowly stood it still. */
	read.start<ncfg_tray_read>(QString(), [](ncfg_connection &reader) {
		ncfg_tray_read got;

		got.profiles_ok = reader.profiles(&got.profiles, &got.chosen, &got.profiles_error);
		got.links_ok = reader.links(&got.links, &got.error);
		if (!got.links_ok) {
			return got;
		}
		for (const ncfg_link_row &link : std::as_const(got.links)) {
			if (link.main_radio) {
				got.radio = link.name;
				break;
			}
		}
		if (!got.radio.isEmpty()) {
			got.status_ok = reader.wifi_status(got.radio, &got.status, nullptr);
		}
		got.connectivity_ok = reader.connectivity(&got.state, &got.error);
		if (got.connectivity_ok) {
			QString ignored;

			(void)reader.devices(&got.devices, &ignored);
		}
		return got;
	}, [this](const ncfg_tray_read &got) { show_state(got); });
}

void ncfg_tray::show_state(const ncfg_tray_read &got)
{
	/* Before the link check, and unconditionally: a daemon that refuses
	 * `links` refuses `profiles` too, and the submenu then carries the same
	 * sentence rather than being silently empty. */
	profiles_ok = got.profiles_ok;
	profiles_seen = got.profiles;
	profile_chosen = got.chosen;
	profiles_error = got.profiles_error;
	rebuild_profiles();

	const QList<ncfg_link_row> &links = got.links;
	const QString              &error = got.error;

	if (!got.links_ok) {
		/* The daemon's own words, including a refusal naming the tier. A
		 * tray that said "unavailable" would throw away the sentence that
		 * says what to do about it. */
		state_action->setText(error);
		icon->setToolTip(error);
		icon->setIcon(state_icon(ncfg_reach::offline));
		disconnect_action->setEnabled(false);
		radio.clear();
		rebuild_join(QString());
		return;
	}

	radio = got.radio;

	QString current;
	QString blocked;
	QString own_station;
	QStringList given_up;
	if (!radio.isEmpty()) {
		const ncfg_wifi_status_row &status = got.status;
		if (got.status_ok) {
			current = status.network;
			blocked = status.blocked;
			given_up = status.given_up;
			/* Only where it has not joined: then its sentence is the reason. */
			if (status.state != QLatin1String("COMPLETED")) {
				own_station = status.own_station;
			}
		}
	}
	rebuild_join(current);

	/* **Asked, not worked out.** This function used to derive the rung from
	 * the links -- an address here, a default route there, a radio's
	 * association somewhere else -- and so did the TDE tray, in its own
	 * transcription, and the NetworkManager shim in a coarser vocabulary.
	 * 0146 settled what the rungs mean; it did not settle where they are
	 * computed, and four copies drifted. The daemon answers now (0243).
	 *
	 * Two faults went with the derivation and are gone with it. Every
	 * addressed interface that was not `lo` counted, including one that is
	 * administratively down -- so a wired-only machine with docker installed
	 * reported itself locally connected and named a bridge to nowhere. And
	 * the probe verdict netcfgd already computes was consulted by nothing, so
	 * a captive portal read as connected here. */
	const ncfg_connectivity_row &state = got.state;
	if (!got.connectivity_ok) {
		state_action->setText(error);
		icon->setToolTip(error);
		icon->setIcon(state_icon(ncfg_reach::offline));
		disconnect_action->setEnabled(false);
		state_known = false;
		return;
	}

	/* **Said, because the icon alone is easy to miss.** A dropped network
	 * changes a 22-pixel picture in a corner, and the first sign of it was
	 * otherwise a page that would not load. Only on a change, and never for
	 * the first answer, which is where things stand rather than news. */
	if (state_known) {
		const QString notice = notice_for(last_state, state);
		if (!notice.isEmpty()) {
			icon->showMessage(QStringLiteral("netcfgd"), notice,
			                  QSystemTrayIcon::Information, 4000);
		}
	}
	last_state = state;
	state_known = true;

	const ncfg_reach reach = reach_of(state.rung);
	QString line = line_for(state);
	/* **Why it is offline, where the answer is a key on the keyboard.** A
	 * radio switched off by rfkill reads as one in range of nothing; the
	 * daemon says which, and what clears it. */
	if (!blocked.isEmpty()) {
		line += QStringLiteral(" -- %1").arg(blocked);
	}
	/* And where it is the supplicant that stopped: the wifi tab's words. */
	if (!given_up.isEmpty()) {
		line += QStringLiteral(" -- gave up on %1 after repeated failures, usually a wrong "
		                       "passphrase")
		            .arg(given_up.join(QStringLiteral(", ")));
	}
	/* And where netcfgd's own station holds the radio, which no supplicant
	 * gives up on: its own sentence, the wifi tab's. */
	if (!own_station.isEmpty()) {
		line += QStringLiteral(" -- netcfgd's own station: %1").arg(own_station);
	}
	const QStringList on = rebuild_vpns(links, got.devices);
	if (!on.isEmpty()) {
		line += QStringLiteral(" -- VPN %1 on").arg(on.join(QStringLiteral(", ")));
	}
	/* **Connected, and nothing gets through**: the network wants a sign-in
	 * first, which a person finds out from a page that will not load unless
	 * something says so (10.1029). */
	if (!state.portal_url.isEmpty()) {
		line += QStringLiteral(" -- ") + ncfg_portal_words::first();
	}
	sign_in_url = state.portal_url;
	sign_in_action->setVisible(!sign_in_url.isEmpty());
	state_action->setText(line);
	icon->setToolTip(line);
	icon->setIcon(state_icon(reach));
	/* Only a radio can be disconnected, and only when there is one. */
	disconnect_action->setEnabled(!radio.isEmpty());
	wifi_off = !blocked.isEmpty();
	switch_action->setText(wifi_off ? tr("Turn Wi-Fi on") : tr("Turn Wi-Fi off"));
	switch_action->setVisible(!radio.isEmpty() && got.status_ok);
}

/*
 * The daemon's rung as the three the icon draws.
 *
 * `online` and `routed` are one picture: both mean traffic can leave, and the
 * difference between them is whether anybody checked. An operator who wants
 * that difference reads the tooltip, which says it in words.
 */
ncfg_reach ncfg_tray::reach_of(ncfg_rung_t rung)
{
	switch (rung) {
	case ncfg_rung_online:
	case ncfg_rung_routed:
		return ncfg_reach::routed;
	case ncfg_rung_local:
		return ncfg_reach::local;
	case ncfg_rung_offline:
	default:
		return ncfg_reach::offline;
	}
}

/*
 * What the tooltip says.
 *
 * The label first, because it is what somebody opened the menu to read -- the
 * network's name where the machine is on a radio, the interface otherwise. The
 * rung is spelled out after it rather than left to the icon's colour, since
 * the two states that share a picture are exactly the ones worth telling
 * apart in words.
 */
QString ncfg_tray::line_for(const ncfg_connectivity_row &state)
{
	/* **No link named is not the same as offline** (10.777). The daemon
	 * names a primary only where a default route runs, so a machine with an
	 * address and no route -- a network handing out no gateway, a static
	 * address written without one -- is `local` with nothing to name, and
	 * `requires = "address"` makes the same machine `routed`. This said
	 * "offline" for both, beside an icon drawn from the rung that did not. */
	if (state.label.isEmpty()) {
		switch (state.rung) {
		case ncfg_rung_online:
		case ncfg_rung_routed:
			return QStringLiteral("connected");
		case ncfg_rung_local:
			return QStringLiteral("connected, no default route");
		case ncfg_rung_offline:
		default:
			return QStringLiteral("offline");
		}
	}
	switch (state.rung) {
	case ncfg_rung_online:
		return QStringLiteral("%1 -- reachable").arg(state.label);
	case ncfg_rung_routed:
		return state.label;
	case ncfg_rung_local:
		return QStringLiteral("%1 -- no default route").arg(state.label);
	case ncfg_rung_offline:
	default:
		return QStringLiteral("offline");
	}
}

/*
 * Which changes are worth interrupting somebody for: `ncfg_connectivity_notice`
 * decides, because the TDE tray says the same things. This is the conversion.
 */
QString ncfg_tray::notice_for(const ncfg_connectivity_row &before,
                              const ncfg_connectivity_row &after)
{
	/* A sign-in wanted, or done (10.1029): news the rung alone does not
	 * carry, since a portal leaves the machine routed throughout. */
	if (before.portal_url.isEmpty() && !after.portal_url.isEmpty()) {
		return ncfg_portal_words::wanted(after) + QLatin1Char(' ') + ncfg_portal_words::in_menu();
	}
	if (!before.portal_url.isEmpty() && after.portal_url.isEmpty() && after.connected) {
		return QStringLiteral("Signed in: %1 lets traffic through now.")
		    .arg(after.label.isEmpty() ? before.portal_interface : after.label);
	}
	const QByteArray was = before.label.toUtf8();
	const QByteArray now = after.label.toUtf8();
	char *said = ncfg_connectivity_notice(before.rung, was.constData(), after.rung,
	                                      now.constData());
	const QString out = said ? QString::fromUtf8(said) : QString();
	free(said);
	return out;
}

QList<ncfg_tray_choice> ncfg_tray::choices(const QList<ncfg_access_point_row> &scanned,
                                           const QString &current)
{
	QList<ncfg_tray_choice> out;

	/* **The rule is the client library's** (`ncfg_join_choices`), because the
	 * TDE tray offers the same list and a copy in each is how this project's
	 * clients came to spell one access point three ways. What is here is the
	 * conversion: the rows back into the C shape, borrowing their bytes for
	 * the length of the call. */
	QList<QByteArray> held;
	std::vector<ncfg_access_point_t> points(static_cast<size_t>(scanned.size()));
	for (int i = 0; i < scanned.size(); i++) {
		held.append(scanned.at(i).name.toUtf8());
		held.append(scanned.at(i).configured.toUtf8());
	}
	for (int i = 0; i < scanned.size(); i++) {
		ncfg_access_point_t &point = points[static_cast<size_t>(i)];
		point.name = held[i * 2].data();
		point.named = scanned.at(i).named ? 1 : 0;
		point.configured = held[i * 2 + 1].data();
		point.signal = scanned.at(i).signal;
	}
	const QByteArray wanted = current.toUtf8();

	ncfg_join_choices_t found = {};
	if (!ncfg_join_choices(points.data(), points.size(), wanted.constData(), &found)) {
		return out;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_tray_choice choice;
		choice.network = QString::fromUtf8(found.items[i].network);
		choice.label = QString::fromUtf8(found.items[i].label);
		choice.signal = found.items[i].signal;
		choice.current = found.items[i].current != 0;
		out.append(choice);
	}
	ncfg_join_choices_free(&found);
	return out;
}

QList<ncfg_tray_new_choice> ncfg_tray::new_choices(const QList<ncfg_access_point_row> &scanned)
{
	QList<ncfg_tray_new_choice> out;

	/* `ncfg_new_choices`'s rule, and the same conversion as `choices`. */
	QList<QByteArray> held;
	std::vector<ncfg_access_point_t> points(static_cast<size_t>(scanned.size()));
	for (int i = 0; i < scanned.size(); i++) {
		held.append(scanned.at(i).ssid.toUtf8());
		held.append(scanned.at(i).name.toUtf8());
		held.append(scanned.at(i).configured.toUtf8());
	}
	for (int i = 0; i < scanned.size(); i++) {
		const ncfg_access_point_row &row = scanned.at(i);
		ncfg_access_point_t &point = points[static_cast<size_t>(i)];
		point.ssid = held[i * 3].data();
		point.name = held[i * 3 + 1].data();
		point.named = row.named ? 1 : 0;
		point.configured = held[i * 3 + 2].data();
		point.signal = row.signal;
		point.secured = row.secured ? 1 : 0;
		point.enterprise = row.enterprise ? 1 : 0;
		point.owe = row.owe ? 1 : 0;
	}

	ncfg_new_choices_t found = {};
	if (!ncfg_new_choices(points.data(), points.size(), &found)) {
		return out;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_tray_new_choice choice;
		choice.ssid = QString::fromUtf8(found.items[i].ssid);
		choice.label = QString::fromUtf8(found.items[i].label);
		choice.signal = found.items[i].signal;
		choice.secured = found.items[i].secured != 0;
		choice.enterprise = found.items[i].enterprise != 0;
		choice.owe = found.items[i].owe != 0;
		out.append(choice);
	}
	ncfg_new_choices_free(&found);
	return out;
}

void ncfg_tray::rebuild_join(const QString &current)
{
	join_menu->clear();

	if (radio.isEmpty()) {
		QAction *none = join_menu->addAction(QStringLiteral("no wireless interface"));
		none->setEnabled(false);
		return;
	}

	/* Results belong to the radio that heard them. A machine whose first
	 * wireless interface changed since -- a dongle pulled out -- does not
	 * offer the old one's networks against the new one. */
	if (scanned_radio != radio) {
		scanned.clear();
		scan_stale.clear();
		scanned_at = QDateTime();
		scanned_radio = radio;
	}

	if (scanned_at.isNull()) {
		/* Said rather than left empty: an empty submenu reads as "nothing in
		 * range", and nobody has looked. */
		QAction *never = join_menu->addAction(QStringLiteral("not scanned yet"));
		never->setEnabled(false);
	} else {
		/* When, because these results are the last time somebody asked and
		 * a laptop moves. And why they are old, where the daemon said. */
		QString when = QStringLiteral("seen at %1")
		                   .arg(scanned_at.toString(QStringLiteral("HH:mm")));
		if (!scan_stale.isEmpty()) {
			when += QStringLiteral(" -- the previous scan's: %1").arg(scan_stale);
		}
		QAction *header = join_menu->addAction(when);
		header->setEnabled(false);

		const QList<ncfg_tray_choice> found = choices(scanned, current);
		if (found.isEmpty()) {
			QAction *empty = join_menu->addAction(QStringLiteral("no saved network in range"));
			empty->setEnabled(false);
		}
		for (const ncfg_tray_choice &choice : found) {
			QAction *action = join_menu->addAction(
			    QStringLiteral("%1  (%2%)")
			        .arg(choice.label)
			        .arg(ncfg_signal_percent(choice.signal)));
			action->setCheckable(true);
			action->setChecked(choice.current);
			/* The one already joined is ticked and does nothing: asking the
			 * supplicant to select the network it is on can reassociate,
			 * which is a dropped connection for a click that meant "yes,
			 * this one". The rebuild puts the tick back. */
			if (choice.current) {
				connect(action, &QAction::triggered, this, &ncfg_tray::refresh);
				continue;
			}
			const QString network = choice.network;
			connect(action, &QAction::triggered, this, [this, network] { join(network); });
		}

		/* The first few only: a scan in a block of flats hears dozens, and a
		 * menu that long buries the saved networks above it. The rest are
		 * on the wifi tab, which `Another network...` opens. */
		const QList<ncfg_tray_new_choice> heard = new_choices(scanned);
		const int shown = static_cast<int>(qMin(heard.size(), static_cast<qsizetype>(8)));
		if (shown > 0) {
			join_menu->addSeparator();
			QAction *title = join_menu->addAction(QStringLiteral("New networks"));
			title->setEnabled(false);
		}
		for (int i = 0; i < shown; i++) {
			const ncfg_tray_new_choice &choice = heard.at(i);
			const QString kind = choice.enterprise ? QStringLiteral("enterprise")
			                     : choice.secured  ? QStringLiteral("passphrase")
			                     : choice.owe      ? QStringLiteral("encrypted")
			                                       : QStringLiteral("open");
			/* A percentage on NetworkManager's curve, which is the scale a
			 * laptop's owner has met in every other applet (10.775). */
			QAction *action = join_menu->addAction(QStringLiteral("%1  (%2%, %3)...")
			                                           .arg(choice.label)
			                                           .arg(ncfg_signal_percent(choice.signal))
			                                           .arg(kind));
			connect(action, &QAction::triggered, this, [this, choice] { add_network(choice); });
		}
	}

	join_menu->addSeparator();
	QAction *again = join_menu->addAction(QStringLiteral("Scan for networks"));
	connect(again, &QAction::triggered, this, &ncfg_tray::scan);
	QAction *other = join_menu->addAction(QStringLiteral("Another network..."));
	connect(other, &QAction::triggered, this, &ncfg_tray::wifi_requested);
	QAction *hidden = join_menu->addAction(QStringLiteral("Hidden network..."));
	connect(hidden, &QAction::triggered, this, &ncfg_tray::add_hidden);
}

void ncfg_tray::scan()
{
	if (radio.isEmpty()) {
		return;
	}
	/* Synchronous, as the wifi tab's is: it blocks for as long as the radio
	 * takes. The menu has closed by the time this runs, and the tooltip
	 * says what is happening for the seconds it takes. */
	icon->setToolTip(QStringLiteral("scanning %1...").arg(radio));

	QList<ncfg_access_point_row> points;
	QString stale;
	QString error;
	if (!connection->wifi_scan(radio, &points, &stale, &error)) {
		/* The daemon's words, which name the tier or the missing
		 * supplicant. The previous results are kept: they are still what
		 * was last heard, and their time says how old. */
		say_failure(error);
		return;
	}
	scanned = points;
	scan_stale = stale;
	scanned_at = QDateTime::currentDateTime();
	scanned_radio = radio;
	refresh();

	/* The menu closed when the scan was chosen, so what it found is said
	 * where it can be seen without reopening it. */
	const int saved = choices(scanned, QString()).size();
	const int heard = new_choices(scanned).size();
	QString said = saved == 0 ? QStringLiteral("No saved network in range.")
	                          : QStringLiteral("%1 saved network(s) in range.").arg(saved);
	if (heard > 0) {
		said += QStringLiteral(" %1 new one(s) heard.").arg(heard);
	}
	if (saved > 0 || heard > 0) {
		said += QStringLiteral(" Choose under Connect to.");
	}
	icon->showMessage(QStringLiteral("netcfgd"), said, QSystemTrayIcon::Information, 4000);
}

void ncfg_tray::add_hidden()
{
	ncfg_tray_new_choice choice;
	if (radio.isEmpty() || !ncfg_ask_hidden_network(nullptr, &choice.ssid, &choice.label,
	                                                &choice.secured, &choice.enterprise,
	                                                &choice.owe)) {
		return;
	}
	add_network(choice, true);
}

void ncfg_tray::add_network(const ncfg_tray_new_choice &choice, bool hidden)
{
	if (radio.isEmpty()) {
		return;
	}
	/* The window's own dialog, so a network added here is the network the
	 * wifi tab would have added -- the same fields, the same refusals, and
	 * the passphrase sent once and forgotten. No parent: the window may be
	 * hidden, and a dialog parented to a hidden window is one nobody sees. */
	ncfg_add_network_dialog dialog(connection, choice.ssid, choice.label, choice.secured,
	                               choice.enterprise);
	if (hidden) {
		dialog.set_hidden();
	}
	if (choice.owe) {
		dialog.set_owe();
	}
	if (dialog.exec() != QDialog::Accepted) {
		return;
	}
	added_ssid = choice.ssid;
	added_id = dialog.chosen_id();
	added_label = choice.label;
	added_looks = 0;
	icon->setToolTip(QStringLiteral("joining %1...").arg(choice.label));
	join_added();
}

void ncfg_tray::join_added()
{
	if (added_ssid.isEmpty()) {
		return;
	}
	/* **The daemon writes the block and loads it on its own time**: the
	 * write is answered before the watcher has re-read the configuration,
	 * and `wifi_connect` joins only networks the loaded document names. So
	 * this looks for the network among the saved ones -- by SSID, since the
	 * id may be the daemon's choice -- and asks again shortly while it is
	 * not there yet. Bounded: twenty looks half a second apart, after which
	 * the operator is told where to find it rather than waited on. */
	QList<ncfg_saved_network_row> saved;
	QString error;
	QString found;
	if (connection->saved_networks(&saved, &error)) {
		for (const ncfg_saved_network_row &network : saved) {
			if (network.ssid == added_ssid &&
			    (added_id.isEmpty() || network.id == added_id)) {
				found = network.id;
				break;
			}
		}
	}
	if (!found.isEmpty()) {
		added_ssid.clear();
		join(found);
		return;
	}
	if (++added_looks < 20) {
		QTimer::singleShot(500, this, &ncfg_tray::join_added);
		return;
	}
	const QString label = added_label;
	added_ssid.clear();
	const QString said =
	    error.isEmpty()
	        ? QStringLiteral("%1 was added and is not loaded yet. Choose it under Connect "
	                         "to once it is.")
	              .arg(label)
	        : error;
	refresh();
	say_failure(said);
}

/* **By a notification, and not in the menu alone** (10.1205): it closed as its entry was
 * chosen, and its line is the link's state again as soon as that is read. */
void ncfg_tray::say_failure(const QString &why)
{
	state_action->setText(why);
	icon->setToolTip(why);
	icon->showMessage(QStringLiteral("netcfgd"), why, QSystemTrayIcon::Warning, 8000);
}

void ncfg_tray::join(const QString &network)
{
	if (radio.isEmpty() || network.isEmpty()) {
		return;
	}
	QString error;
	if (!ncfg_join_network(connection, nullptr, radio, network, &error)) {
		say_failure(error);
		return;
	}
	refresh();
	emit changed();
}

void ncfg_tray::activated(int reason)
{
	if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
		emit window_requested();
	}
}

void ncfg_tray::switch_wifi()
{
	QString error;

	if (!connection->wifi_switch(wifi_off, &error)) {
		say_failure(error);
		return;
	}
	refresh();
	emit changed();
}

void ncfg_tray::disconnect_radio()
{
	if (radio.isEmpty()) {
		return;
	}
	QString error;
	if (!connection->wifi_disconnect(radio, &error)) {
		say_failure(error);
		return;
	}
	refresh();
	emit changed();
}

#ifndef Q_OS_ANDROID
void ncfg_tray::alarms_answered(const QList<QByteArray> &pages, bool busy, bool whole)
{
	alarms_asking = false;
	/* `busy`, its round waiting on another host: no look at all, and soon again. */
	if (busy) {
		alarms_last = alarms_last.addSecs(-27);
	}
	for (const QByteArray &page : pages) {
		for (const QString &notice : alarm_notices(page, &alarms_known, !alarms_looked)) {
			icon->showMessage(QStringLiteral("netcfgd"), notice, QSystemTrayIcon::Warning, 8000);
		}
	}
	if (whole) {
		alarms_looked = true;
	}
}
#endif

void ncfg_tray::rebuild_profiles()
{
	profile_menu->clear();

	/* As the last refresh read them: drawn again, never asked again here. */
	const QList<ncfg_profile_row> &found = profiles_seen;
	const QString                 &chosen = profile_chosen;
	const QString                 &error = profiles_error;
	if (!profiles_ok) {
		/* The daemon's own words, including a refusal naming the tier --
		 * disabled rather than hidden, because a menu that silently loses an
		 * entry looks like a machine with no profiles. */
		QAction *why = profile_menu->addAction(error);
		why->setEnabled(false);
		return;
	}

	/* Exclusive, because a machine is on one profile or none. The group is
	 * parented to the menu so it goes when the menu is cleared. */
	QActionGroup *group = new QActionGroup(profile_menu);
	group->setExclusive(true);

	/* First, and named for what it is. 0151: an absent selection is the
	 * default and is not a profile called "none" -- the machine runs its own
	 * configuration. Saying "None chosen" rather than "None" is the whole
	 * distinction, in the one place an operator meets it. */
	QAction *none = profile_menu->addAction(QStringLiteral("None chosen"));
	none->setCheckable(true);
	none->setChecked(chosen.isEmpty());
	group->addAction(none);
	connect(none, &QAction::triggered, this, [this] { choose_profile(QString()); });

	if (found.isEmpty()) {
		QAction *empty =
		    profile_menu->addAction(QStringLiteral("no profiles on this machine"));
		empty->setEnabled(false);
		return;
	}

	profile_menu->addSeparator();
	for (const ncfg_profile_row &profile : found) {
		/* The shipped ones say so. An operator with their own `offline`
		 * beside the packaged one should be able to tell which they are
		 * about to select. */
		const QString label = profile.shipped
		    ? QStringLiteral("%1  (shipped)").arg(profile.name)
		    : profile.name;
		QAction *action = profile_menu->addAction(label);
		/* What choosing it does (10.1040): a tray is where somebody who does
		 * not read configuration chooses, and the names alone do not say. */
		action->setToolTip(profile.about);
		action->setCheckable(true);
		action->setChecked(profile.name == chosen);
		group->addAction(action);
		const QString name = profile.name;
		connect(action, &QAction::triggered, this, [this, name] { choose_profile(name); });
	}
}

bool ncfg_tray::vpn_is_on(const QString &name, const QString &kind,
    const QList<ncfg_link_row> &links)
{
	for (const ncfg_link_row &link : links) {
		if (link.name == name) {
			return link.state != QLatin1String("down") &&
			       (kind != QLatin1String("xfrm") || !link.addresses.isEmpty());
		}
	}
	return false;
}

QStringList ncfg_tray::rebuild_vpns(const QList<ncfg_link_row> &links,
                                    const QList<ncfg_device_row> &devices)
{
	QStringList on;
	QStringList refused_now;

	vpn_menu->clear();
	for (const ncfg_device_row &device : devices) {
		if (device.kind != QLatin1String("wireguard") && device.kind != QLatin1String("openvpn") &&
		    device.kind != QLatin1String("xfrm") && device.kind != QLatin1String("openconnect")) {
			continue;
		}
		/* One held off where this machine is (10.1186) is on and says so: unticked, the
		 * next press would only turn on what is on. */
		QString held;
		for (const ncfg_link_row &link : links) {
			held = link.name == device.name ? ncfg_link_held_off_shown(link) : held;
		}
		const bool is_up = held.isEmpty() && vpn_is_on(device.name, device.kind, links);
		/* A workplace's says why it is not up (10.1215). One still trying is on; one whose
		 * login was turned down is off, and ticking it offers the login once more. */
		bool          refused = false;
		const QString said = ncfg_vpn_said_shown(device, &refused);
		if (refused) {
			refused_now << device.name;
			/* One a person signs in to says so in the menu, and is no news. */
			if (!vpns_refused.contains(device.name) && !device.by_person) {
				icon->showMessage(QStringLiteral("netcfgd"),
				    tr("The VPN %1 is not connected: %2").arg(device.name, said),
				    QSystemTrayIcon::Warning, 8000);
			}
		}
		if (held.isEmpty()) {
			held = said;
		}
		const bool is_on = is_up || (!held.isEmpty() && !refused);
		QAction *action = vpn_menu->addAction(held.isEmpty() ? device.name
		    : tr("%1 -- %2").arg(device.name, held));
		action->setCheckable(true);
		action->setChecked(is_on);
		if (is_up) {
			on << device.name;
		}
		const QString name = device.name;
		connect(action, &QAction::triggered, this, [this, name, is_on, by_person = device.by_person] {
			QString error;
			/* Signing in is what turns such a one on (10.1217). */
			if (!is_on && by_person) {
				if (!ncfg_vpn_sign_in::run(connection, name, nullptr, &error) && !error.isEmpty()) {
					QMessageBox::warning(nullptr, QStringLiteral("netcfgd"), error);
				}
				refresh();
				emit changed();
				return;
			}
			set_vpn(name, !is_on);
		});
	}
	vpns_refused = refused_now;
	vpn_menu->menuAction()->setVisible(!vpn_menu->isEmpty());
	return on;
}

void ncfg_tray::set_vpn(const QString &name, bool on)
{
	QString error;
	if (!connection->set_tunnel(name, on, &error)) {
		/* The daemon's words, as everywhere here; and the tick put back. */
		QMessageBox::warning(nullptr, QStringLiteral("netcfgd"), error);
	}
	refresh();
	emit changed();
}

void ncfg_tray::choose_profile(const QString &name)
{
	/* **Asked first, and this is the menu's stand-in for the plan.** The
	 * daemon reconciles a changed configuration on its own, so writing the
	 * selection is the change -- there is no later step at which somebody
	 * would get to look. A profile switch is the strongest case for that
	 * caution: it can take down the link the operator is connected over. */
	const QString what = name.isEmpty()
	    ? QStringLiteral("Stop using a profile, and run this machine's own configuration?")
	    : QStringLiteral("Switch to the \"%1\" profile?").arg(name);
	const QMessageBox::StandardButton answer = QMessageBox::question(nullptr,
	    QStringLiteral("netcfgd"),
	    what + QStringLiteral("\n\nThe network is reconfigured as soon as this is "
	                          "written. Over a remote connection, this can take the "
	                          "link down."),
	    QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
	if (answer != QMessageBox::Yes) {
		/* Put the ticks back where they were: the menu already moved the
		 * check to what was clicked, and nothing was written. */
		rebuild_profiles();
		return;
	}

	/* The gui never spells netcfgd's own drop-in name: `profile_set` is a verb
	 * and the daemon owns where the selection is written. An empty name is
	 * "stop using a profile". */
	QString error;
	if (!connection->profile_set(name, &error)) {
		/* The daemon's words, which name the tier when the refusal is one. */
		QMessageBox::warning(nullptr, QStringLiteral("netcfgd"), error);
	}
	refresh();
	emit changed();
}
