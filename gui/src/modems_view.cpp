/*
 * modems_view.cpp -- the modems table described in modems_view.h.
 *
 * The table itself is `ncfg_table_view`, shared with every other list here.
 * What is left is this view's subject: which columns, and the three states a
 * modem can be in.
 */
#include "modems_view.h"

#include "counted.h"
#include "ncfg_connection.h"
#include "table_view.h"

#include <QCoreApplication>
#include <QVBoxLayout>

namespace {

/* "the machine is on it" against "netcfgd wants it and the link has not been
 * cycled yet" against "it is running, but not on what was asked for first".
 * Three states rather than a tick, because an operator watching a modem that
 * will not attach is exactly the person who needs them told apart -- and a
 * fallback that succeeded looks like a machine configured that way unless
 * something says otherwise. */
QString source_state_of(const ncfg_modem_row &modem)
{
	if (modem.cycle_pending) {
		return QStringLiteral("switching");
	}
	if (modem.sim.size() > 1 && modem.selected != modem.sim.value(0)) {
		return QStringLiteral("fallen back");
	}
	if (!modem.sim.isEmpty()) {
		return QStringLiteral("on its first choice");
	}
	return QString();
}

/* And whether it is on another operator's network, which is what an operator
 * abroad asks first (10.1197). */
QString state_of(const ncfg_modem_row &modem)
{
	QStringList said;
	const QString source = source_state_of(modem);
	if (modem.roaming == QLatin1String("held")) {
		said << QCoreApplication::translate("ncfg_modems_view",
		    "no data: on another operator's network");
	} else if (!modem.roaming.isEmpty()) {
		said << QCoreApplication::translate("ncfg_modems_view",
		    "roaming on another operator's network");
	}
	if (!source.isEmpty()) {
		said << source;
	}
	return said.join(QStringLiteral(", "));
}

/* The cards, one source per line, with the one the module is reading now
 * marked. Only the sources a card has actually been read on: the mux shows the
 * module one SIM at a time, so a source netcfgd has never been on has nothing
 * to show, and an empty cell says that better than a placeholder would. */
QString cards_of(const ncfg_modem_row &modem)
{
	QStringList lines;
	for (const ncfg_sim_card &card : modem.cards) {
		const QString here =
		    modem.selected == card.source ? QStringLiteral(" (in use)") : QString();
		lines << QStringLiteral("%1 %2%3").arg(card.source, card.iccid, here);
	}
	return lines.join(QStringLiteral(", "));
}

/* Whose nameservers the modem's interface takes (10.1103), from the device's
 * configuration: the `modems` answer is what is observed and does not carry
 * it. One `show` per modem, on this tab only; a machine has one or two. */
QString resolvers_of(ncfg_connection *connection, const QString &device)
{
	ncfg_device_config config;
	QString            ignored;
	if (!connection->device_config(device, &config, &ignored) || !config.has_modem) {
		return QString();
	}
	if (config.resolvers == QLatin1String("context")) {
		return QCoreApplication::translate("ncfg_modems_view", "the context's");
	}
	if (config.resolvers == QLatin1String("lease")) {
		return QCoreApplication::translate("ncfg_modems_view", "the lease's");
	}
	return QCoreApplication::translate("ncfg_modems_view", "the lease's (default)");
}

} /* namespace */

ncfg_modems_view::ncfg_modems_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "modems", [this](const QString &said) { emit reported(said); })
{
	/* In the order the questions get asked: which device, what was asked for,
	 * what is in force, whether netcfgd is mid-switch, the APN, and which card
	 * turned out to be in each source. The last two change least -- the APN
	 * never, and a card only when somebody opens the unit. */
	QStringList columns;
	columns << QStringLiteral("device") << QStringLiteral("sim") << QStringLiteral("in use")
	        << QStringLiteral("state") << QStringLiteral("apn")
	        << tr("nameservers") << QStringLiteral("cards");
	table = new ncfg_table_view(columns, QStringLiteral("modems_note"), this);

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);
}

namespace {

/* What the modems view read, off the window's thread (10.1110). */
struct modems_read {
	bool ok = false;
	QList<ncfg_modem_row> found;
	/* Each modem's `nameservers` cell, by `resolvers_of`: a read too. */
	QStringList resolvers;
	QString error;
};

} /* namespace */

void ncfg_modems_view::refresh()
{
	read.start<modems_read>(QString(), [](ncfg_connection &reader) {
		modems_read got;

		got.ok = reader.modems(&got.found, &got.error);
		for (const ncfg_modem_row &modem : std::as_const(got.found)) {
			got.resolvers << resolvers_of(&reader, modem.device);
		}
		return got;
	}, [this](const modems_read &got) {
		show_read(got.ok, got.found, got.resolvers, got.error);
	});
}

void ncfg_modems_view::show_read(bool ok, const QList<ncfg_modem_row> &found,
                                 const QStringList &resolvers, const QString &error)
{
	if (!ok) {
		table->show_error(error);
		emit reported(error);
		return;
	}

	QList<QStringList> rows;
	for (const ncfg_modem_row &modem : found) {
		QStringList cells;
		cells << modem.device;
		/* The order matters and a comma keeps it visible. An unordered
		 * rendering would lose the one thing the list is: what to try
		 * next. */
		cells << modem.sim.join(QStringLiteral(", "));
		cells << modem.selected;
		cells << state_of(modem);
		cells << modem.apn;
		cells << resolvers.value(int(rows.size()));
		cells << cards_of(modem);
		rows << cells;
	}
	table->show_rows(rows);

	if (rows.isEmpty()) {
		table->set_note(QStringLiteral(
		    "No device in the configuration has a `modem` block. A cellular machine "
		    "declares one -- device wwan0 { modem { sim = [...]; apn = \"...\" } } -- "
		    "and netcfgd chooses among the SIM sources when a probe says the link "
		    "does not work."));
		emit reported(QStringLiteral("no modems configured"));
		return;
	}

	table->set_note(QStringLiteral(
	    "`sim` is what the configuration asks for, in order. `in use` is where netcfgd "
	    "has got to: it moves to the next source when this interface's probe says the "
	    "link does not work, and stops at the last one rather than starting over. A "
	    "modem with no probe configured never falls back. `cards` fills in as sources "
	    "are used -- the mux shows the module one SIM at a time, so the only way to "
	    "learn what is in the other socket is to switch to it, and a source with no "
	    "card listed is one netcfgd has not been on.") + QLatin1Char(' ') +
	    tr("`nameservers` is whose the interface takes: the lease's, from the module's "
	       "DHCP, or the context's, those the mobile network gave with the connection, "
	       "which replace a lease's that answer nothing. The device's settings choose "
	       "it, and whether data is used on another operator's network."));
	emit reported(ncfg_counted(rows.size(), "modem", "modems"));
}
