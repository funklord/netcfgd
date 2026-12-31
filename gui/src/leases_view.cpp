/*
 * leases_view.cpp -- the table described in leases_view.h.
 */
#include "leases_view.h"

#include "counted.h"
#include "firewall_dialog.h"
#include "in_window.h"
#include "ncfg_connection.h"
#include "table_view.h"
#include "traffic_dialog.h"

#include <QDateTime>
#include <QPushButton>
#include <QSet>
#include <QVBoxLayout>

ncfg_leases_view::ncfg_leases_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "leases", [this](const QString &said) { emit reported(said); })
{
	QStringList columns;
	/* The MAC first: a row chosen is found again after a refresh by its first
	 * column, and acting on a row by an interface's name would act on another's. */
	columns << QStringLiteral("mac") << QStringLiteral("name") << QStringLiteral("address")
	        << QStringLiteral("interface") << QStringLiteral("expires") << QStringLiteral("kept");
	table = new ncfg_table_view(columns, QStringLiteral("leases_note"), this);
	change_button = new QPushButton(tr("fixed address, block..."), this);
	change_button->setObjectName(QStringLiteral("change_lease"));
	change_button->setToolTip(tr("Give the device a fixed address and a name, keep it off the "
	                             "internet or off the wifi, or take that back."));
	change_button->setEnabled(false);
	table->add_control(change_button);
	wake_button = new QPushButton(tr("wake"), this);
	wake_button->setObjectName(QStringLiteral("wake_device"));
	wake_button->setToolTip(tr("Switch the device on from here, where its own settings let it: "
	                           "often \"Wake on LAN\" in its BIOS. A fixed address keeps it in this "
	                           "list while it is off."));
	wake_button->setEnabled(false);
	table->add_control(wake_button);
	connect(wake_button, &QPushButton::clicked, this, &ncfg_leases_view::wake_selected);
	auto *traffic_button = new QPushButton(tr("Who uses the internet now..."), this);
	traffic_button->setObjectName(QStringLiteral("show_traffic"));
	traffic_button->setToolTip(tr("How much each device is fetching and sending at this moment."));
	table->add_control(traffic_button);
	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);

	connect(change_button, &QPushButton::clicked, this, &ncfg_leases_view::change_selected);
	connect(traffic_button, &QPushButton::clicked, this, &ncfg_leases_view::show_traffic);
	connect(table, &ncfg_table_view::activated, this, &ncfg_leases_view::change_selected);
	connect(table, &ncfg_table_view::selection_changed, this, [this]() {
		const int row = table->selected_row();

		const bool known = row >= 0 && row < devices.size() && !devices.at(row).mac.isEmpty();

		change_button->setEnabled(known);
		wake_button->setEnabled(known);
	});
}

namespace {

struct leases_read {
	QList<ncfg_network_device> found;
	QString                    error;
	bool                       ok = false;
};

ncfg_network_device *device_of(QList<ncfg_network_device> *found, const QString &interface,
    const QString &mac)
{
	for (ncfg_network_device &one : *found) {
		if (one.mac.compare(mac, Qt::CaseInsensitive) == 0 && !one.mac.isEmpty() &&
		    (interface.isEmpty() || one.interface == interface)) {
			return &one;
		}
	}
	return nullptr;
}

/* The one there is, or a row for a device that holds no lease now. */
ncfg_network_device *device_or_new(QList<ncfg_network_device> *found, const QString &interface,
    const QString &mac)
{
	ncfg_network_device *there = device_of(found, interface, mac);

	if (!there) {
		ncfg_network_device added;

		added.interface = interface;
		/* As a lease file has it: the compiled document writes them in capitals. */
		added.mac = mac.toLower();
		*found << added;
		there = &found->last();
	}
	return there;
}

/*
 * The leases, and beside them what the document keeps about each device. Only
 * the leases failing is a failure: the rest is said to be out of reach on the
 * dialog's own controls, and the list is worth showing without it.
 */
leases_read read_devices(ncfg_connection &reader)
{
	leases_read                     got;
	QList<ncfg_lease_row>           leases;
	QList<ncfg_reserved_row>        reservations;
	QList<ncfg_access_point_config> access_points;
	QList<ncfg_config_row>          files;
	ncfg_firewall_settings          firewall;
	QSet<QString>                   drop_ins;
	QString                         firewall_error, reserved_error, ignored;

	got.ok = reader.leases(&leases, &got.error);
	if (!got.ok) {
		return got;
	}
	for (const ncfg_lease_row &lease : std::as_const(leases)) {
		ncfg_network_device one;

		one.interface = lease.interface;
		one.address = lease.address;
		one.mac = lease.mac;
		one.name = lease.hostname;
		one.leased = true;
		one.expires = lease.expires;
		got.found << one;
	}

	const bool reserved_read = reader.reservations(&reservations, &reserved_error);
	for (const ncfg_reserved_row &each : std::as_const(reservations)) {
		ncfg_network_device *one = device_or_new(&got.found, each.interface, each.mac);

		one->reserved = true;
		one->reserved_name = each.name;
		one->reserved_address = each.address;
	}

	(void)reader.access_points(&access_points, &ignored);
	for (const ncfg_access_point_config &each : std::as_const(access_points)) {
		QList<ncfg_station_row> stations;
		QString                 policy;

		if (each.running) {
			(void)reader.stations(each.device, &stations, &policy, &ignored);
		}
		for (ncfg_network_device &one : got.found) {
			bool here = one.interface == each.device;

			for (const ncfg_station_row &station : std::as_const(stations)) {
				here = here || station.address.compare(one.mac, Qt::CaseInsensitive) == 0;
			}
			if (here && !one.mac.isEmpty()) {
				one.access_point = each.id;
			}
		}
		if (each.acl_policy == QLatin1String("deny")) {
			for (const QString &mac : each.stations.split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
				if (mac.startsWith(QLatin1Char('@')) || mac.contains(QLatin1Char('*'))) {
					continue;
				}
				/* Wherever its lease stands: on a bridge the lease is the bridge's. */
				ncfg_network_device *one = device_of(&got.found, QString(), mac);

				one = one ? one : device_or_new(&got.found, each.device, mac);
				one->access_point = each.id;
			}
		}
	}

	const bool firewall_read = reader.firewall(&firewall, &firewall_error);
	for (const QString &mac : ncfg_blocked_devices(firewall)) {
		if (mac.startsWith(QLatin1Char('@')) || mac.contains(QLatin1Char('*')) ||
		    device_of(&got.found, QString(), mac)) {
			continue;
		}
		(void)device_or_new(&got.found, QString(), mac);
	}

	/* A block written by hand is not a client's to change (10.778). */
	const bool listed = reader.configs(&files, &ignored);
	for (const ncfg_config_row &file : std::as_const(files)) {
		drop_ins.insert(file.name);
		if (file.file.startsWith(QStringLiteral("conf.d/"))) {
			drop_ins.insert(file.file.section(QLatin1Char('/'), 1).section(QStringLiteral(".conf"), 0, 0));
		}
	}
	const QString by_hand = ncfg_lease_dialog::tr("%1 is written by hand in a configuration file, "
	    "which netcfgd's clients leave as it is: change it there.");
	for (ncfg_network_device &one : got.found) {
		if (!reserved_read) {
			one.no_reservation = reserved_error;
		} else if (one.interface.isEmpty()) {
			one.no_reservation = ncfg_lease_dialog::tr("It has not been seen on a network this "
			    "machine gives addresses on, so there is none to fix.");
		} else if (listed && !drop_ins.contains(QStringLiteral("interface-%1").arg(one.interface))) {
			one.no_reservation = by_hand.arg(QStringLiteral("interface %1").arg(one.interface));
		}
		one.block = ncfg_block_of(firewall, one.mac);
		if (!firewall_read) {
			one.no_block = firewall_error;
		} else if (listed && firewall.present &&
		    !drop_ins.contains(QString::fromLatin1(ncfg_firewall_drop_in))) {
			one.no_block = by_hand.arg(ncfg_lease_dialog::tr("The firewall"));
		}
		for (const ncfg_access_point_config &each : std::as_const(access_points)) {
			if (each.id != one.access_point) {
				continue;
			}
			one.off_wifi = ncfg_kept_off(each, one.mac);
			if (listed && !drop_ins.contains(QStringLiteral("access-point-%1").arg(each.id))) {
				one.no_wifi = by_hand.arg(QStringLiteral("access_point \"%1\"").arg(each.id));
			}
		}
	}
	return got;
}

} /* namespace */

ncfg_network_device ncfg_leases_view::device(const QString &mac) const
{
	for (const ncfg_network_device &one : devices) {
		if (one.mac.compare(mac, Qt::CaseInsensitive) == 0) {
			return one;
		}
	}
	return ncfg_network_device();
}

void ncfg_leases_view::refresh()
{
	/* Off the window's thread (10.1110): the read, then what it is shown as. */
	read.start<leases_read>(QString(), read_devices, [this](const leases_read &got) {
		show_devices(got.ok, got.found, got.error);
	});
}

void ncfg_leases_view::show_devices(bool ok, const QList<ncfg_network_device> &found,
    const QString &error)
{
	devices = found;
	if (!ok) {
		devices.clear();
		table->show_error(error);
		emit reported(error);
		return;
	}
	QList<QStringList> rows;
	int                leased = 0;
	for (const ncfg_network_device &one : found) {
		QStringList kept;

		if (one.reserved) {
			kept << tr("fixed address");
		}
		if (one.block.blocked) {
			kept << ncfg_block_words(one.block);
		}
		if (one.off_wifi) {
			kept << tr("off the wifi");
		}
		leased += one.leased ? 1 : 0;
		rows << QStringList { one.mac.isEmpty() ? QStringLiteral("(DHCPv6)") : one.mac,
			one.reserved ? one.reserved_name : one.name,
			one.leased ? one.address : one.reserved_address, one.interface,
			!one.leased         ? tr("no lease now")
			: one.expires == 0 ? QStringLiteral("never")
			                   : QDateTime::fromSecsSinceEpoch(one.expires).toString(Qt::ISODate),
			kept.join(QStringLiteral(", ")) };
	}
	table->show_rows(rows);
	if (rows.isEmpty()) {
		table->set_note(QStringLiteral(
		    "No leases. A `dhcp_server` block on an interface hands out addresses, and each "
		    "one it gives shows here until it expires."));
		emit reported(QStringLiteral("no leases"));
		return;
	}
	table->set_note(tr("From each DHCP server's lease file. The name is a fixed address's, or the "
	                   "one the client sent. A device something is kept about stays listed "
	                   "without a lease."));
	emit reported(leased ? ncfg_counted(leased, "lease", "leases") : QStringLiteral("no leases"));
}

void ncfg_leases_view::show_traffic()
{
	ncfg_traffic_dialog dialog(connection, this);

	(void)ncfg_exec(&dialog);
}

void ncfg_leases_view::wake_selected()
{
	const int row = table->selected_row();

	if (row < 0 || row >= devices.size() || devices.at(row).mac.isEmpty()) {
		return;
	}
	const ncfg_network_device &one = devices.at(row);
	const QString              name = one.reserved ? one.reserved_name : one.name;
	QString                    error;
	if (!connection->wake(one.mac, one.interface, &error)) {
		emit reported(error);
		return;
	}
	emit reported(tr("called %1 on %2 to wake; it says nothing back, and shows here once it asks for "
	                 "an address").arg(name.isEmpty() ? one.mac : name, one.interface));
}

void ncfg_leases_view::change_selected()
{
	const int row = table->selected_row();

	if (row < 0 || row >= devices.size() || devices.at(row).mac.isEmpty()) {
		return;
	}
	ncfg_lease_dialog dialog(connection, devices.at(row), this);
	const bool        saved = ncfg_exec(&dialog) == QDialog::Accepted;
	if (saved) {
		emit reported(dialog.outcome());
	}
	if (dialog.wrote()) {
		refresh();
		emit changed();
	}
}
