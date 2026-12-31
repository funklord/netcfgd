/*
 * traffic_dialog.cpp -- the dialog described in traffic_dialog.h.
 */
#include "traffic_dialog.h"

#include "table_view.h"

#include <QDialogButtonBox>
#include <QLocale>
#include <QTimer>
#include <QVBoxLayout>

/* Often enough to watch a download stop, and long enough to be a rate. */
static constexpr int BETWEEN_MS = 2000;

namespace {

struct look_read {
	ncfg_traffic_look look;
	QString           error;
	bool              ok = false;
};

/* Bits a second, in the unit a connection is sold by. */
QString rate(qint64 bytes, qint64 over_ms)
{
	const double bits = over_ms > 0 ? static_cast<double>(bytes) * 8000.0 / static_cast<double>(over_ms) : 0.0;

	return bits >= 1e6
	    ? ncfg_traffic_dialog::tr("%1 Mbit/s").arg(QLocale().toString(bits / 1e6, 'f', 1))
	    : ncfg_traffic_dialog::tr("%1 kbit/s").arg(QLocale().toString(bits / 1e3, 'f', 0));
}

} /* namespace */

QList<QStringList> ncfg_traffic_cells(const ncfg_traffic_look &look)
{
	QList<QStringList> rows;

	for (const ncfg_traffic_row &one : look.devices) {
		const QString called = one.address.isEmpty() ? ncfg_traffic_dialog::tr("this machine itself")
		    : !one.name.isEmpty()                    ? one.name
		    : !one.mac.isEmpty()                     ? one.mac
		                                             : one.address;

		rows << QStringList { called, one.address, rate(one.down, look.over_ms), rate(one.up, look.over_ms),
			QLocale().toString(one.connections) };
	}
	return rows;
}

ncfg_traffic_dialog::ncfg_traffic_dialog(ncfg_connection *connection, QWidget *parent)
    : QDialog(parent), read(connection, this, "traffic", [this](const QString &said) { table->set_note(said); })
{
	setWindowTitle(tr("Who uses the internet now"));
	setObjectName(QStringLiteral("traffic_dialog"));
	resize(680, 400);

	table = new ncfg_table_view({ tr("Device"), tr("Address"), tr("Down"), tr("Up"), tr("Connections") },
	    QStringLiteral("traffic_note"), this);
	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

	auto *layout = new QVBoxLayout(this);
	layout->addWidget(table);
	layout->addWidget(buttons);

	often = new QTimer(this);
	often->setInterval(BETWEEN_MS);
	connect(often, &QTimer::timeout, this, &ncfg_traffic_dialog::look_again);
	often->start();
	table->set_note(tr("Looking..."));
	look_again();
}

void ncfg_traffic_dialog::look_again()
{
	/* One still out is waited for: another would only shorten the time it is over. */
	if (read.reading()) {
		return;
	}
	read.start<look_read>(QString(), [](ncfg_connection &reader) {
		look_read got;

		got.ok = reader.traffic(&got.look, &got.error);
		return got;
	}, [this](const look_read &got) {
		if (!got.ok) {
			/* A refusal is the same two seconds later. */
			often->stop();
			table->show_error(got.error);
			return;
		}
		if (got.look.over_ms == 0) {
			table->set_note(tr("Measuring for two seconds..."));
			return;
		}
		table->show_rows(ncfg_traffic_cells(got.look));
		if (got.look.devices.isEmpty()) {
			table->set_note(tr("No device has a connection to the internet now."));
		} else if (got.look.uncounted > 0) {
			table->set_note(tr("%n connection(s) from before the counting began show as idle until "
			    "they are opened again.", nullptr, static_cast<int>(got.look.uncounted)));
		} else {
			table->set_note(tr("The most first. What devices send each other at home is not in it."));
		}
	});
}
