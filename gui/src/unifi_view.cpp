/*
 * unifi_view.cpp -- the list and the details described in unifi_view.h.
 */
#include "unifi_view.h"

#include "drop_ins.h"
#include "hand_written.h"
#include "in_window.h"
#include "table_view.h"
#include "unifi_dialog.h"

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

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table, 1);
	layout->addWidget(devices, 1);
	layout->addWidget(networks, 1);
	layout->addWidget(broadcasts, 1);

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
}
