/*
 * switches_view.cpp -- the list and the ports described in switches_view.h.
 */
#include "switches_view.h"

#include "drop_ins.h"
#include "hand_written.h"
#include "in_window.h"
#include "switch_dialog.h"
#include "switch_vlans.h"
#include "table_view.h"

#include <QLoggingCategory>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

const QLoggingCategory &switches_log()
{
	static const QLoggingCategory category("netcfgd.gui.switches", QtInfoMsg);

	return category;
}

/* What the switches view read, off the window's thread (10.1110). */
struct switches_read {
	bool                           ok = false;
	QList<ncfg_managed_switch_row> switches;
	QStringList                    secrets;
	QSet<QString>                  hand;
	QString                        error;
};

} /* namespace */

ncfg_switches_view::ncfg_switches_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "switches", [this](const QString &said) { emit reported(said); })
{
	table = new ncfg_table_view({ tr("name"), tr("address"), tr("switch"), tr("VLANs set"),
	                              tr("ports") },
	    QStringLiteral("switches_note"), this);
	table->setObjectName(QStringLiteral("switches_table"));
	table->say_when_empty(tr("No managed switch yet: \"new switch...\" adds one"));

	edit_button = new QPushButton(tr("view / change"), this);
	edit_button->setObjectName(QStringLiteral("edit_switch"));
	edit_button->setEnabled(false);
	table->add_control(edit_button);
	auto *new_button = new QPushButton(tr("new switch..."), this);
	new_button->setObjectName(QStringLiteral("new_switch"));
	table->add_control(new_button);

	ports = new ncfg_table_view({ tr("port"), tr("link"), tr("PVID"), tr("untagged"), tr("tagged"),
	                              tr("PoE"), tr("alias"), tr("hears") },
	    QStringLiteral("switch_ports_note"), this);
	ports->setObjectName(QStringLiteral("switch_ports"));

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table, 1);
	layout->addWidget(ports, 2);

	connect(edit_button, &QPushButton::clicked, this, &ncfg_switches_view::edit_selected);
	connect(new_button, &QPushButton::clicked, this, &ncfg_switches_view::new_switch);
	connect(table, &ncfg_table_view::activated, this, &ncfg_switches_view::edit_selected);
	connect(table, &ncfg_table_view::selection_changed, this, [this]() {
		edit_button->setEnabled(table->selected_row() >= 0);
		show_ports();
	});
}

void ncfg_switches_view::open(const ncfg_managed_switch_row &sw)
{
	ncfg_switch_dialog dialog(connection, sw, secret_names, this);
	if (!sw.name.isEmpty() && hand.contains(sw.name)) {
		ncfg_show_read_only(&dialog, QStringLiteral("`managed_switch %1`").arg(sw.name));
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	refresh();
	emit changed();
}

void ncfg_switches_view::edit_selected()
{
	const int row = table->selected_row();
	if (row >= 0 && row < switches.size()) {
		open(switches.at(row));
	}
}

void ncfg_switches_view::new_switch()
{
	open(ncfg_managed_switch_row());
}

void ncfg_switches_view::refresh()
{
	read.start<switches_read>(QString(), [](ncfg_connection &reader) {
		switches_read          got;
		QList<ncfg_secret_row> stored;
		QString                ignored;

		got.ok = reader.managed_switches(&got.switches, &got.error);
		/* Only offered in the dialog's lists: a store that cannot be listed
		 * leaves a reference to be typed. */
		if (got.ok && reader.secrets(&stored, &ignored)) {
			for (const ncfg_secret_row &one : stored) {
				got.secrets << one.name;
			}
		}
		QStringList names;
		for (const ncfg_managed_switch_row &sw : got.switches) {
			names << sw.name;
		}
		got.hand = ncfg_hand_written(reader, QStringLiteral("managed_switch"), names);
		return got;
	}, [this](const switches_read &got) {
		show_read(got.ok, got.switches, got.secrets, got.hand, got.error);
	});
}

/* One switch's state as the list says it. */
static QString state_of(const ncfg_managed_switch_row &sw)
{
	if (!sw.observed) {
		return QCoreApplication::translate("ncfg_switches_view", "not read yet");
	}
	if (!sw.reachable) {
		return QCoreApplication::translate("ncfg_switches_view", "no answer: %1").arg(sw.note);
	}
	QString said = sw.seen_system_name.isEmpty() ? sw.object_id : sw.seen_system_name;
	if (!sw.standard_vlans) {
		said = QCoreApplication::translate("ncfg_switches_view", "%1, no standard VLANs").arg(said);
	}
	return said;
}

void ncfg_switches_view::show_read(bool ok, const QList<ncfg_managed_switch_row> &read_switches,
                                   const QStringList &read_secrets, const QSet<QString> &read_hand,
                                   const QString &error)
{
	switches = read_switches;
	secret_names = read_secrets;
	hand = read_hand;
	if (!ok) {
		switches.clear();
		table->show_error(error);
		ports->show_rows({});
		emit reported(error);
		return;
	}

	QList<QStringList> rows;
	for (const ncfg_managed_switch_row &sw : switches) {
		int up = 0;
		for (const ncfg_switch_port_seen_row &port : sw.seen_ports) {
			up += port.link == 1;
		}
		rows << QStringList { sw.name, sw.address, state_of(sw),
			sw.vlans.isEmpty() ? tr("none") : QString::number(sw.vlans.size()),
			sw.observed && sw.reachable ? tr("%1 of %2 up").arg(up).arg(sw.seen_ports.size())
			                            : QString() };
	}
	table->show_rows(rows);
	for (int at = 0; at < switches.size(); at++) {
		table->set_cell_tip(at, 2, switches.at(at).note.isEmpty() ? switches.at(at).object_id
		                                                         : switches.at(at).note);
	}
	qCDebug(switches_log(), "%lld managed switch(es) drawn", (long long)switches.size());
	if (rows.isEmpty()) {
		table->set_note(tr(
		    "No `managed_switch` block. A switch that cannot run netcfgd is set by the host that "
		    "reaches it, over SNMP: its VLANs, each port's PVID, alias and PoE. New switch... "
		    "writes the block, and the plan says what it would set."));
		show_ports();
		emit reported(tr("no managed switches configured"));
		return;
	}
	table->set_note(tr(
	    "Only the VLANs a block names are set; others on the switch are left. What a change "
	    "would set is in the plan, and an apply is confirmed as any other."));
	show_ports();
	emit reported(tr("%n managed switch(es)", nullptr, int(rows.size())));
}

void ncfg_switches_view::show_ports()
{
	const int row = table->selected_row();
	if (row < 0 || row >= switches.size()) {
		ports->show_rows({});
		ports->set_note(switches.isEmpty() ? QString()
		                                   : tr("Choose a switch to see its ports."));
		return;
	}
	const ncfg_managed_switch_row &sw = switches.at(row);
	if (!sw.observed || !sw.reachable) {
		ports->show_rows({});
		ports->set_note(!sw.observed
		                    ? tr("netcfgd has not read %1 yet.").arg(sw.name)
		                    : tr("%1 did not answer: %2").arg(sw.name, sw.note));
		return;
	}
	const QMap<QString, ncfg_switch_membership> held = ncfg_switch_memberships(sw.seen_vlans);
	QList<QStringList>                          rows;
	for (const ncfg_switch_port_seen_row &port : sw.seen_ports) {
		const ncfg_switch_membership one = held.value(port.name);
		QStringList                  heard;
		for (const ncfg_switch_neighbour_row &neighbour : sw.neighbours) {
			if (neighbour.port == port.name) {
				heard << tr("%1 on %2").arg(neighbour.system_name.isEmpty() ? neighbour.chassis
				                                                            : neighbour.system_name,
				                            neighbour.port_id);
			}
		}
		rows << QStringList { port.name,
			port.link == 1   ? tr("up")
			: port.link == 0 ? (port.enabled == 0 ? tr("disabled") : tr("down"))
			                 : tr("unknown"),
			port.pvid ? QString::number(port.pvid) : QString(),
			one.untagged ? QString::number(one.untagged) : QString(),
			ncfg_switch_vids_text(one.tagged),
			port.poe == 1 ? tr("on") : port.poe == 0 ? tr("off") : QString(),
			port.alias, heard.join(QStringLiteral("; ")) };
	}
	ports->show_rows(rows);
	QString note = sw.neighbours.isEmpty()
	                   ? (sw.neighbours_note.isEmpty() ? tr("No port hears a neighbour over LLDP.")
	                                                   : sw.neighbours_note)
	                   : tr("%n neighbour(s) heard over LLDP.", nullptr, int(sw.neighbours.size()));
	if (sw.age > 0) {
		note += QLatin1Char(' ') + tr("Read %n second(s) ago.", nullptr, sw.age);
	}
	ports->set_note(note);
}
