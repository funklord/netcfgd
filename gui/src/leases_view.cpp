/*
 * leases_view.cpp -- the table described in leases_view.h.
 */
#include "leases_view.h"

#include "counted.h"
#include "ncfg_connection.h"
#include "table_view.h"

#include <QDateTime>
#include <QVBoxLayout>

ncfg_leases_view::ncfg_leases_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "leases", [this](const QString &said) { emit reported(said); })
{
	QStringList columns;
	columns << QStringLiteral("interface") << QStringLiteral("address")
	        << QStringLiteral("mac") << QStringLiteral("name") << QStringLiteral("expires");
	table = new ncfg_table_view(columns, QStringLiteral("leases_note"), this);
	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);
}

namespace {

struct leases_read {
	QList<ncfg_lease_row> found;
	QString               error;
	bool                  ok = false;
};

} /* namespace */

void ncfg_leases_view::refresh()
{
	/* Off the window's thread (10.1110): the read, then what it is shown as. */
	read.start<leases_read>(QString(), [](ncfg_connection &reader) {
		leases_read got;

		got.ok = reader.leases(&got.found, &got.error);
		return got;
	}, [this](const leases_read &got) {
		show_leases(got.ok, got.found, got.error);
	});
}

void ncfg_leases_view::show_leases(bool ok, const QList<ncfg_lease_row> &found, const QString &error)
{
	if (!ok) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	QList<QStringList> rows;
	for (const ncfg_lease_row &lease : found) {
		rows << QStringList { lease.interface, lease.address,
			lease.mac.isEmpty() ? QStringLiteral("(DHCPv6)") : lease.mac, lease.hostname,
			lease.expires == 0
			    ? QStringLiteral("never")
			    : QDateTime::fromSecsSinceEpoch(lease.expires).toString(Qt::ISODate) };
	}
	table->show_rows(rows);
	if (rows.isEmpty()) {
		table->set_note(QStringLiteral(
		    "No leases. A `dhcp_server` block on an interface hands out addresses, and each "
		    "one it gives shows here until it expires."));
		emit reported(QStringLiteral("no leases"));
		return;
	}
	table->set_note(QStringLiteral(
	    "From each DHCP server's lease file. The name is the one the client sent, left "
	    "blank where it is not a plain host name."));
	emit reported(ncfg_counted(rows.size(), "lease", "leases"));
}
