/*
 * unifi_view.cpp -- the list and the details described in unifi_view.h.
 */
#include "unifi_view.h"

#include "drop_ins.h"
#include "hand_written.h"
#include "in_window.h"
#include "table_view.h"
#include "unifi_dialog.h"

#include <qtkit/qtkit_finger.h>
#include <qtkit/qtkit_fit.h>

#include <QLoggingCategory>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

const QLoggingCategory &unifi_view_log()
{
	static const QLoggingCategory category("netcfgd.gui.unifi", QtInfoMsg);

	return category;
}

struct unifi_read {
	bool                  ok = false;
	QList<ncfg_unifi_row> controllers;
	QStringList           secrets;
	QSet<QString>         hand;
	QString               error;
};

} /* namespace */

ncfg_unifi_view::ncfg_unifi_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "unifi", [this](const QString &said) { emit reported(said); })
{
	table = new ncfg_table_view({ tr("name"), tr("controller"), tr("state"), tr("certificate"),
	                              tr("devices") },
	    QStringLiteral("unifi_note"), this);
	table->setObjectName(QStringLiteral("unifi_table"));
	table->say_when_empty(tr("No UniFi controller yet: \"new controller...\" adds one"));
	edit_button = new QPushButton(tr("view / change"), this);
	edit_button->setObjectName(QStringLiteral("edit_unifi"));
	edit_button->setEnabled(false);
	table->add_control(edit_button);
	auto *new_button = new QPushButton(tr("new controller..."), this);
	new_button->setObjectName(QStringLiteral("new_unifi"));
	table->add_control(new_button);

	devices = new ncfg_table_view({ tr("device"), tr("model"), tr("state"), tr("firmware"),
	                                tr("address") },
	    QStringLiteral("unifi_devices_note"), this);
	devices->setObjectName(QStringLiteral("unifi_devices"));
	networks = new ncfg_table_view({ tr("network"), tr("VLAN"), tr("enabled"), tr("managed by"),
	                                 tr("netcfgd's") },
	    QStringLiteral("unifi_networks_note"), this);
	networks->setObjectName(QStringLiteral("unifi_networks"));
	broadcasts = new ncfg_table_view({ tr("WiFi network"), tr("security"), tr("network"),
	                                   tr("bands"), tr("enabled"), tr("passphrase") },
	    QStringLiteral("unifi_broadcasts_note"), this);
	broadcasts->setObjectName(QStringLiteral("unifi_broadcasts"));
	air = new ncfg_table_view({ tr("device"), tr("WiFi network"), tr("BSSID"), tr("band"),
	                            tr("channel"), tr("clients"), tr("radio's clients"),
	                            tr("air busy") },
	    QStringLiteral("unifi_air_note"), this);
	air->setObjectName(QStringLiteral("unifi_air"));
	ports = new ncfg_table_view({ tr("switch"), tr("port"), tr("name"), tr("link"), tr("PoE"),
	                              tr("native"), tr("tagged"), tr("networks from") },
	    QStringLiteral("unifi_ports_note"), this);
	ports->setObjectName(QStringLiteral("unifi_ports"));

	/*
	 * **What a controller holds scrolls under its list** (10.1136). Six tables
	 * one over the other asked for 727 pixels on a phone, and a tab widget
	 * is as tall as its tallest page: the whole window ran 400 pixels past the bottom of the
	 * screen, and the links tab's buttons with it. So the five that show the
	 * chosen controller are one page that scrolls, each a few rows tall at
	 * the least, and the list of controllers and its buttons stay where they
	 * are. Where the window has the room -- a desktop's -- the page fills it
	 * and nothing scrolls, the five sharing it as they did.
	 */
	auto *details = new QWidget(this);
	auto *details_layout = new QVBoxLayout(details);
	details_layout->setContentsMargins(0, 0, 0, 0);
	for (ncfg_table_view *one : { devices, networks, broadcasts, air, ports }) {
		one->setParent(details);
		one->show_at_least(4);
		details_layout->addWidget(one, 1);
	}
	auto *details_area = new qtkit_form_area(details, this);
	details_area->setObjectName(QStringLiteral("unifi_details"));
	qtkit_scroll_by_finger(details_area);

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table, 1);
	layout->addWidget(details_area, 5);

	connect(edit_button, &QPushButton::clicked, this, &ncfg_unifi_view::edit_selected);
	connect(new_button, &QPushButton::clicked, this, &ncfg_unifi_view::new_controller);
	connect(table, &ncfg_table_view::activated, this, &ncfg_unifi_view::edit_selected);
	connect(table, &ncfg_table_view::selection_changed, this, [this]() {
		edit_button->setEnabled(table->selected_row() >= 0);
		show_details();
	});
}

void ncfg_unifi_view::open(const ncfg_unifi_row &controller)
{
	ncfg_unifi_dialog dialog(connection, controller, secret_names, this);
	if (!controller.name.isEmpty() && hand.contains(controller.name)) {
		ncfg_show_read_only(&dialog, QStringLiteral("`unifi %1`").arg(controller.name));
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	refresh();
	emit changed();
}

void ncfg_unifi_view::edit_selected()
{
	const int row = table->selected_row();
	if (row >= 0 && row < controllers.size()) {
		open(controllers.at(row));
	}
}

void ncfg_unifi_view::new_controller()
{
	open(ncfg_unifi_row());
}

void ncfg_unifi_view::refresh()
{
	read.start<unifi_read>(QString(), [](ncfg_connection &reader) {
		unifi_read             got;
		QList<ncfg_secret_row> stored;
		QString                ignored;

		got.ok = reader.unifis(&got.controllers, &got.error);
		if (got.ok && reader.secrets(&stored, &ignored)) {
			for (const ncfg_secret_row &one : stored) {
				got.secrets << one.name;
			}
		}
		QStringList names;
		for (const ncfg_unifi_row &controller : got.controllers) {
			names << controller.name;
		}
		got.hand = ncfg_hand_written(reader, QStringLiteral("unifi"), names);
		return got;
	}, [this](const unifi_read &got) {
		show_read(got.ok, got.controllers, got.secrets, got.hand, got.error);
	});
}

void ncfg_unifi_view::show_read(bool ok, const QList<ncfg_unifi_row> &read_controllers,
                                const QStringList &read_secrets, const QSet<QString> &read_hand,
                                const QString &error)
{
	controllers = read_controllers;
	secret_names = read_secrets;
	hand = read_hand;
	if (!ok) {
		controllers.clear();
		table->show_error(error);
		show_details();
		emit reported(error);
		return;
	}
	QList<QStringList> rows;
	for (const ncfg_unifi_row &controller : controllers) {
		QString state = !controller.observed ? tr("not asked yet")
		                : controller.reached ? tr("Network %1").arg(controller.version)
		                                     : tr("not reached");
		rows << QStringList { controller.name, controller.url, state,
			ncfg_unifi_pin_text(controller),
			controller.reached ? QString::number(controller.devices.size()) : QString() };
	}
	table->show_rows(rows);
	for (int at = 0; at < controllers.size(); at++) {
		if (!controllers.at(at).problem.isEmpty()) {
			table->set_cell_tip(at, 2, controllers.at(at).problem);
		}
	}
	qCDebug(unifi_view_log(), "%lld UniFi controller(s) drawn", (long long)controllers.size());
	if (rows.isEmpty()) {
		table->set_note(tr(
		    "No `unifi` block. A UniFi controller's networks and WiFi broadcasts are set from "
		    "this host over its documented API, with a key from the secret store and the "
		    "controller recognised by its certificate. New controller... writes the block."));
		show_details();
		emit reported(tr("no UniFi controllers configured"));
		return;
	}
	table->set_note(tr(
	    "Only what a block names is netcfgd's: what somebody else made there is changed where "
	    "the block names it and never removed. The plan says what would change."));
	show_details();
	emit reported(tr("%n UniFi controller(s)", nullptr, int(rows.size())));
}

void ncfg_unifi_view::show_details()
{
	const int row = table->selected_row();
	if (row < 0 || row >= controllers.size()) {
		devices->show_rows({});
		networks->show_rows({});
		broadcasts->show_rows({});
		devices->set_note(controllers.isEmpty() ? QString()
		                                        : tr("Choose a controller to see what it holds."));
		networks->set_note(QString());
		broadcasts->set_note(QString());
		show_private(ncfg_unifi_row());
		return;
	}
	const ncfg_unifi_row &controller = controllers.at(row);
	if (!controller.observed || !controller.reached) {
		devices->show_rows({});
		networks->show_rows({});
		broadcasts->show_rows({});
		QString said = !controller.observed ? tr("netcfgd has not asked %1 yet.").arg(controller.name)
		                                    : tr("%1 was not reached: %2")
		                                          .arg(controller.name, controller.problem);
		if (controller.certificate_matches == 0) {
			said += QLatin1Char(' ') +
			        tr("It presented %1, not the certificate the block pins. Compare it with "
			           "the one its own pages show before taking it: a machine in between "
			           "would show its own.")
			            .arg(controller.presented);
		}
		devices->set_note(said);
		networks->set_note(QString());
		broadcasts->set_note(QString());
		show_private(ncfg_unifi_row());
		return;
	}
	QList<QStringList> rows;
	for (const ncfg_unifi_device_seen_row &device : controller.devices) {
		rows << QStringList { device.name, device.model, device.state,
			device.firmware_updatable ? tr("%1, an update waits").arg(device.firmware)
			                          : device.firmware,
			device.address };
	}
	devices->show_rows(rows);
	devices->set_note(!controller.devices_problem.isEmpty()
	                      ? tr("The devices were not listed: %1").arg(controller.devices_problem)
	                      : tr("%n device(s) in site %1.", nullptr, int(rows.size()))
	                            .arg(controller.site));

	rows.clear();
	for (const ncfg_unifi_network_seen_row &network : controller.networks) {
		const bool ours = controller.owned.contains(QStringLiteral("vlan ") + network.name);
		rows << QStringList { network.name, network.vlan_id ? QString::number(network.vlan_id) : QString(),
			network.enabled ? tr("yes") : tr("no"), network.management,
			ours ? tr("made by netcfgd") : QString() };
	}
	networks->show_rows(rows);
	networks->set_note(tr("Every network of the site; only those netcfgd made are ever taken "
	                      "away by it."));

	rows.clear();
	for (const ncfg_unifi_broadcast_seen_row &point : controller.broadcasts) {
		rows << QStringList { point.name, point.security,
			point.vlan.isEmpty() ? tr("native") : point.vlan, point.bands,
			point.enabled ? tr("yes") : tr("no"),
			point.passphrase_matches == 1   ? tr("the store's")
			: point.passphrase_matches == 0 ? tr("differs from the store's")
			                                : QString() };
	}
	broadcasts->show_rows(rows);
	broadcasts->set_note(tr("The WiFi networks the block names or netcfgd made. A passphrase "
	                        "is compared with the store's by the daemon and never shown."));
	show_private(controller);
}

namespace {

/* A number the controller gave, or an empty cell where it did not. */
QString given(int value, const QString &unit = QString())
{
	return value < 0 ? QString() : QString::number(value) + unit;
}

QString device_of(const QString &name, const QString &mac)
{
	return name.isEmpty() ? mac : name;
}

} /* namespace */

void ncfg_unifi_view::show_private(const ncfg_unifi_row &controller)
{
	if (controller.name.isEmpty() || !controller.observed || !controller.reached) {
		air->show_rows({});
		ports->show_rows({});
		air->set_note(QString());
		ports->set_note(QString());
		return;
	}
	if (!controller.private_read) {
		air->show_rows({});
		ports->show_rows({});
		qCDebug(unifi_view_log(), "unifi %s: no private rows: %s", qUtf8Printable(controller.name),
		        qUtf8Printable(controller.private_note));
		air->set_note(controller.private_note.isEmpty()
		                  ? tr("The controller's private API was not read.")
		                  : tr("The controller's private API: %1").arg(controller.private_note));
		ports->set_note(QString());
		return;
	}
	QList<QStringList> rows;
	QSet<QString>      radios_shown;
	for (const ncfg_unifi_bssid_seen_row &bssid : controller.bssids) {
		const ncfg_unifi_radio_seen_row *radio = nullptr;
		for (const ncfg_unifi_radio_seen_row &one : controller.radios) {
			if (!bssid.device.isEmpty() && !bssid.radio.isEmpty() && one.device == bssid.device &&
			    one.radio == bssid.radio) {
				radio = &one;
				radios_shown.insert(one.device + QLatin1Char(' ') + one.radio);
				break;
			}
		}
		rows << QStringList { device_of(bssid.device_name, bssid.device), bssid.essid, bssid.bssid,
			bssid.band.isEmpty() ? bssid.radio : tr("%1 GHz").arg(bssid.band),
			given(bssid.channel), given(bssid.clients), radio ? given(radio->clients) : QString(),
			radio ? given(radio->utilisation, QStringLiteral(" %")) : QString() };
	}
	/* A radio with no BSSID still has clients and a channel to show. */
	for (const ncfg_unifi_radio_seen_row &radio : controller.radios) {
		if (radios_shown.contains(radio.device + QLatin1Char(' ') + radio.radio)) {
			continue;
		}
		rows << QStringList { device_of(radio.device_name, radio.device), QString(), QString(),
			radio.band.isEmpty() ? radio.radio : tr("%1 GHz").arg(radio.band),
			given(radio.channel), QString(), given(radio.clients),
			given(radio.utilisation, QStringLiteral(" %")) };
	}
	air->show_rows(rows);
	air->set_note(rows.isEmpty()
	                  ? tr("No access point's radios: the controller has none adopted, or gave "
	                       "none. Read only, from the controller's private API.")
	                  : tr("Read only, from the controller's private API on Network %1. An empty "
	                       "cell is one the controller did not give.")
	                        .arg(controller.version));

	rows.clear();
	for (const ncfg_unifi_port_seen_row &port : controller.ports) {
		QString link = port.link == 1 ? (port.speed > 0 ? tr("up, %1 Mbit/s").arg(port.speed)
		                                                : tr("up"))
		             : port.link == 0 ? tr("no link")
		                              : QString();
		QString poe = port.poe_capable == 0 ? tr("none")
		            : port.poe_watts.isEmpty() ? port.poe_mode
		                                       : tr("%1, %2 W").arg(port.poe_mode, port.poe_watts);
		QString tagged = port.tagging == QLatin1String("block_all") ? tr("none")
		               : port.tagging == QLatin1String("auto")
		                   ? (port.excluded.isEmpty()
		                          ? tr("all")
		                          : tr("all but %1").arg(port.excluded.join(QStringLiteral(", "))))
		               : port.tagging == QLatin1String("custom")
		                   /* Network 10.6 keeps a custom choice as the networks
		                    * excluded, and names none tagged. */
		                   ? (!port.tagged.isEmpty() || port.excluded.isEmpty()
		                          ? port.tagged.join(QStringLiteral(", "))
		                          : tr("all but %1").arg(port.excluded.join(QStringLiteral(", "))))
		                   : QString();
		rows << QStringList { device_of(port.device_name, port.device), given(port.port),
			port.name, link, poe, port.native, tagged,
			port.networks_from == QLatin1String("override") ? tr("its override")
			                                                : port.networks_from };
	}
	ports->show_rows(rows);
	ports->set_note(rows.isEmpty()
	                    ? tr("No switch ports: the controller has no switch adopted, or gave none.")
	                    : tr("Read only. A port's networks are its override's, or else its "
	                         "profile's; an empty cell is one the controller did not give."));
}
