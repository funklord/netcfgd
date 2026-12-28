/*
 * links_view.cpp -- the devices table described in links_view.h.
 */
#include "links_view.h"

#include "in_window.h"
#include "layout.h"
#include "counted.h"
#include "hand_written.h"
#include "explain_dialog.h"
#include "interface_dialog.h"
#include "linkset_dialog.h"
#include "ncfg_connection.h"
#include "network_dialog.h"
#include "table_view.h"

#include <QComboBox>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStringList>
#include <QVBoxLayout>

/* The unfiltered choice, spelled once so the dropdown and the test agree. */
static const QString ALL = QStringLiteral("all");

ncfg_links_view::ncfg_links_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "links", [this](const QString &said) { emit reported(said); })
{
	/* In the order an operator reads them: what it is called, what it is,
	 * whether it is working, what it joined, and what it has. The MAC is last
	 * because it is the one nobody looks at first.
	 *
	 * `network` sits beside `state` rather than at the end because it is part
	 * of the same answer for a radio: a wireless link that is up is up *on*
	 * something, and which network that is decides the link's route metric
	 * (0153). Blank for every wired link, which is most of them -- and a blank
	 * column is the honest rendering, since a cable has no network to be on.
	 *
	 * **`kind` was here and is not, and the reason was visible rather than
	 * argued.** With `configured` added the table stopped fitting: a
	 * horizontal scrollbar appeared and the MAC was truncated mid-address.
	 * `kind` is the column that had stopped paying for itself -- it reads
	 * `device` for a real card and for the loopback, which is the client's
	 * substitute for the empty string the kernel reports, while `category`
	 * already says `ethernet` and `loopback`; and where the kernel does give a
	 * kind -- `bridge`, `wireguard` -- `category` says the same word. On this
	 * machine it added nothing to any row and cost the width that truncated
	 * the MAC. The kernel's own kind is still in `ncfg_link_row` for anything
	 * that wants it. */
	/* `link`, not `interface`. The first column holds both kinds of block now
	 * -- an interface and a saved wifi network are both links -- and a header
	 * saying `interface` over a row called `OpenPC.se` is the same confusion
	 * the two-row list had, moved into the heading. */
	QStringList columns;
	columns << QStringLiteral("link") << QStringLiteral("category")
	        << QStringLiteral("presence") << QStringLiteral("configured")
	        /* Which group is already deciding about this link. Beside
	         * `configured` because it is the same kind of fact -- what the
	         * document says about the row -- and before the observed columns
	         * for the same reason. */
	        << QStringLiteral("set")
	        << QStringLiteral("state")
	        /* What uses the link now (10.1041): NFS served or mounted over
	         * it, which netcfgd will not cut. Beside `state`, being part of
	         * the same answer -- what the link is doing. */
	        << QStringLiteral("in use") << QStringLiteral("device")
	        << QStringLiteral("addresses") << QStringLiteral("mtu")
	        << QStringLiteral("mac")
	        /* Who made the card and what it is (10.1035, the holder's
	         * "mfg/vendor/model"). Last, so it never costs the MAC its width,
	         * which is what a column added mid-table once did. */
	        << QStringLiteral("hardware");
	table = new ncfg_table_view(columns, QStringLiteral("devices_note"), this);

	/* **The filter, and why its words come from the daemon.**
	 *
	 * A link list is long on any machine that does anything -- a laptop here
	 * has a wired port, a radio, a docker bridge and two WireGuard tunnels,
	 * and a machine with saved wifi networks will have many more. "Show me
	 * only the radios" is the question this answers.
	 *
	 * The categories are not worked out here. The kernel reports an empty
	 * `kind` for every real card, so wired, wireless and loopback are one
	 * value there, and knowing a modem needs the *document* rather than the
	 * link. That rule lives in the daemon; this renders the answer. Three
	 * front ends each writing it would be three rules, and the wrong one
	 * would drop rows from a filtered list without saying anything.
	 *
	 * Built from what is actually present rather than from a fixed list, so
	 * the dropdown never offers a category with nothing behind it -- and a
	 * category this build has never heard of still appears, because it came
	 * from the rows. */
	filter = new qtkit_combo_box(this);
	filter->setObjectName(QStringLiteral("link_filter"));
	filter->addItem(ALL);
	table->add_control(ncfg_labelled(QStringLiteral("show"), filter, this));

	configure_button = new QPushButton(QStringLiteral("configure"), this);
	configure_button->setObjectName(QStringLiteral("configure_interface"));
	configure_button->setEnabled(false);
	table->add_control(configure_button);
	/* `view`, so it needs no tier check: a connection that cannot observe
	 * has no rows to select. */
	explain_button = new QPushButton(QStringLiteral("why"), this);
	explain_button->setObjectName(QStringLiteral("explain_interface"));
	explain_button->setEnabled(false);
	table->add_control(explain_button);
	/* **The one control here that needs no row**, because a group being made
	 * has nothing to select. Without it a linkset could be edited and deleted
	 * from this window and never created in it, which is the shape every
	 * feature in this program has had to be rescued from in turn. */
	group_button = new QPushButton(QStringLiteral("new group..."), this);
	group_button->setObjectName(QStringLiteral("new_linkset"));
	table->add_control(group_button);
	/* **The group every laptop wants, in one press** (10.1038): the cable
	 * while one is in, the wifi when not. Shown only where there is a radio
	 * and no `uplink` yet; the daemon decides the rest, and says so where
	 * the machine routes for others. */
	uplink_button = new QPushButton(QStringLiteral("cable, then wifi"), this);
	uplink_button->setObjectName(QStringLiteral("make_uplink"));
	uplink_button->setToolTip(QStringLiteral("Group the cable and the wifi as `uplink`: the "
	    "cable while one is plugged in, the wifi when not, chosen by the link itself."));
	uplink_button->setVisible(false);
	table->add_control(uplink_button);

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);

	connect(filter, &QComboBox::currentTextChanged, this, [this]() { redraw(); });
	connect(configure_button, &QPushButton::clicked, this,
	    &ncfg_links_view::configure_selected);
	connect(table, &ncfg_table_view::activated, this, &ncfg_links_view::configure_selected);
	connect(explain_button, &QPushButton::clicked, this, &ncfg_links_view::explain_selected);
	connect(group_button, &QPushButton::clicked, this, &ncfg_links_view::new_linkset);
	connect(uplink_button, &QPushButton::clicked, this, &ncfg_links_view::make_uplink);
	connect(table, &ncfg_table_view::selection_changed, this, [this]() {
		const bool chosen = table->selected_row() >= 0;
		configure_button->setEnabled(chosen);
		explain_button->setEnabled(chosen);
	});
}

namespace {

/* What the links view read, off the window's thread (10.1110). */
struct links_read {
	bool                      ok = false;
	QString                   error;
	QList<ncfg_link_row>      found;
	QList<ncfg_inventory_row> known;
	QList<ncfg_linkset_row>   sets;
};

} /* namespace */

void ncfg_links_view::refresh()
{
	read.start<links_read>(QString(), [](ncfg_connection &reader) {
		links_read got;
		QString    ignored;

		got.ok = reader.links(&got.found, &got.error);
		if (!got.ok) {
			return got;
		}
		/* **The union, not the kernel's table.** `links()` is what the
		 * machine has; this adds what the document names and the machine
		 * does not have -- a saved wifi network, an interface whose card is
		 * out. A row can be in either set or both, and dropping either half
		 * loses something real: the first would hide a configured network
		 * that is out of range, the second would hide `docker0`.
		 *
		 * A daemon that reports no inventory is one older than this window,
		 * and the list falls back to the kernel's links rather than going
		 * blank. */
		if (!reader.inventory(&got.known, &ignored)) {
			got.known.clear();
		}
		/* The daemon's answer about each group, for the rows that are
		 * groups. A daemon older than this window reports none, and so does
		 * a configuration with no group in it -- neither is a failure, and
		 * both draw the same empty column. */
		if (!reader.linksets(&got.sets, &ignored)) {
			got.sets.clear();
		}
		return got;
	}, [this](const links_read &got) {
		if (!got.ok) {
			/* The daemon's own words. A refusal names the tier that would
			 * have been needed (0013), and replacing that with "could not
			 * load" would throw away the one sentence that says what to do
			 * about it. */
			table->show_error(got.error);
			emit reported(got.error);
			return;
		}
		links = got.found;
		rows_known = got.known;
		sets = got.sets;
		show_links();
	});
}

void ncfg_links_view::show_links()
{
	bool radio = false;
	bool grouped = false;
	for (const ncfg_link_row &link : links) {
		radio = radio || link.wireless;
	}
	for (const ncfg_linkset_row &set : sets) {
		grouped = grouped || set.name == QLatin1String("uplink");
	}
	uplink_button->setVisible(radio && !grouped);
	rebuild_filter();
	redraw();
}

/* Offer every category the rows actually contain, and no others.
 *
 * A fixed list would offer `modem` on a machine with no modem and leave an
 * operator picking it and seeing nothing -- which reads as a broken filter
 * rather than an empty one. Sorted, so the order does not move about between
 * refreshes, with "all" pinned first because it is the way back.
 *
 * The selection is kept across a refresh where the category is still offered.
 * Losing it every few seconds would make the filter unusable on a machine
 * whose links come and go, which is the machine most likely to want one. */
void ncfg_links_view::rebuild_filter()
{
	QStringList present;
	for (const ncfg_inventory_row &row : rows_known) {
		if (!row.category.isEmpty() && !present.contains(row.category)) {
			present << row.category;
		}
	}
	for (const ncfg_link_row &link : links) {
		if (!link.category.isEmpty() && !present.contains(link.category)) {
			present << link.category;
		}
	}
	present.sort();

	const QString chosen = filter->currentText();
	QSignalBlocker quiet(filter);
	filter->clear();
	filter->addItem(ALL);
	filter->addItems(present);
	const int again = filter->findText(chosen);
	filter->setCurrentIndex(again >= 0 ? again : 0);
}

void ncfg_links_view::redraw()
{
	const QString wanted = filter->currentText();
	QList<QStringList> rows;
	QStringList        tips; /* the hardware cell's whole names, row by row */
	QStringList        uses; /* the in-use cell's whole lines, row by row */
	int hidden = 0;

	/* Drawn from the union where the daemon reports one, and from the
	 * kernel's links otherwise. The detail columns come from the observed
	 * link, looked up by name -- a row with no observed link is one that is
	 * not there, and its cells are blank rather than invented. */
	if (!rows_known.isEmpty()) {
		for (const ncfg_inventory_row &known : rows_known) {
			if (!ncfg_link_shows(known.category, wanted)) {
				hidden++;
				continue;
			}
			/* The observed link this row's detail comes from. For an
			 * interface that is itself; for a wifi network it is the radio
			 * carrying it, because the addresses, the state and the lease
			 * live on the radio while the connection they belong to is the
			 * network. That is the join that turned two half-rows into one
			 * whole one. */
			const QString detail_from = known.carrier.isEmpty() ? known.name : known.carrier;
			const ncfg_link_row *seen = nullptr;
			for (const ncfg_link_row &link : links) {
				if (link.name == detail_from) {
					seen = &link;
					break;
				}
			}
			QStringList cells;
			cells << known.name;
			cells << known.category;
			cells << known.presence;
			cells << ncfg_configured_word(known.configured, known.master);
			cells << known.sets;
			/* **A group's row says which member it is using**, where every
			 * other row says what the kernel reports about the link. A group
			 * is not a kernel device -- it has no state of its own -- and
			 * borrowing its chosen member's `up` would tell an operator
			 * nothing they could not see one row down. */
			if (known.subject == QLatin1String("linkset")) {
				cells << ncfg_linkset_standing(sets, known.name);
			} else {
				cells << (seen ? ncfg_link_state_shown(*seen) : QString());
			}
			QString used;
			cells << (seen ? ncfg_link_in_use_shown(*seen, &used) : QString());
			uses << used;
			/* Which hardware is carrying it, for a network. Blank for an
			 * interface, which carries itself and would only repeat column
			 * one. */
			cells << known.carrier;
			cells << (seen ? ncfg_link_addresses_shown(*seen) : QString());
			cells << (seen && seen->mtu ? QString::number(seen->mtu) : QString());
			cells << (seen ? seen->mac : QString());
			QString full;
			cells << (seen ? ncfg_link_hardware_shown(*seen, &full) : QString());
			tips << full;
			rows << cells;
		}
	} else {
		for (const ncfg_link_row &link : links) {
			if (!ncfg_link_shows(link.category, wanted)) {
				hidden++;
				continue;
			}
			QStringList cells;
			cells << link.name;
			cells << link.category;
			/* No inventory to ask, so nothing is claimed: this is a daemon
			 * older than the window, and the kernel has the link, so it is
			 * there. */
			cells << QStringLiteral("present");
			/* No inventory to ask, so this is not claimed either way. An
			 * older daemon does not say which links the document names, and
			 * writing "no" would assert something nobody was told. */
			cells << QString();
			/* And no inventory means no sets: an older daemon has none to
			 * report, and this window does not work them out for itself. */
			cells << QString();
			cells << ncfg_link_state_shown(link);
			QString used;
			cells << ncfg_link_in_use_shown(link, &used);
			uses << used;
			/* No inventory, so no carrier is known. The kernel's own view has
			 * the network on the radio's row, which is the shape this column
			 * replaced -- leaving it blank says less than it could, and says
			 * nothing wrong. */
			cells << QString();
			cells << ncfg_link_addresses_shown(link);
			cells << (link.mtu ? QString::number(link.mtu) : QString());
			cells << link.mac;
			QString full;
			cells << ncfg_link_hardware_shown(link, &full);
			tips << full;
			rows << cells;
		}
	}
	/* Why there is none (10.1145): the filter, or no link at all. */
	table->say_when_empty(hidden > 0 ? tr("No link of this kind: \"show\" has the others")
	                                 : tr("No link on this machine"));
	table->show_rows(rows);
	for (int row = 0; row < tips.size(); row++) {
		table->set_cell_tip(row, 11, tips.at(row));
	}
	for (int row = 0; row < uses.size(); row++) {
		table->set_cell_tip(row, 6, uses.at(row));
	}

	/* The hidden count, said rather than left to be noticed. A filtered list
	 * that looks like the whole machine is how somebody concludes an
	 * interface has gone away. */
	if (rows.isEmpty()) {
		emit reported(hidden ? QStringLiteral("no %1 links (%2 hidden)").arg(wanted).arg(hidden)
		                     : QStringLiteral("no links reported"));
	} else if (hidden) {
		emit reported(QStringLiteral("%1, %2 hidden").arg(ncfg_counted(rows.size(), "link", "links")).arg(hidden));
	} else {
		emit reported(ncfg_counted(rows.size(), "link", "links"));
	}
}

void ncfg_links_view::explain_selected()
{
	const QString name = table->selected_cell(0);
	if (name.isEmpty()) {
		return;
	}

	/* **A group is explained by its members, and the daemon's `explain` is
	 * about interfaces.** Asking it about `uplink` gets the honest answer
	 * "netcfgd has nothing to say about uplink", which is true of that request
	 * and false of the daemon -- it has plenty to say, in the standing it
	 * already published. Said here rather than opening a dialog that would be
	 * wrong. */
	if (ncfg_link_subject(rows_known, name) == QLatin1String("linkset")) {
		emit reported(ncfg_linkset_why(sets, name));
		return;
	}

	ncfg_explain_dialog dialog(connection, name, this);
	ncfg_exec(&dialog);
}



void ncfg_links_view::configure_selected()
{
	/* The name out of the first column, which is where the table puts it. A
	 * row with no name is a row this view did not draw. */
	const QString name = table->selected_cell(0);
	if (name.isEmpty()) {
		return;
	}

	/* Two kinds of row share this list, and configuring them is not the same
	 * job: an interface has a device to set up, a wifi network has an ssid and
	 * a credential. Dispatch on what the row says it is. Before the row
	 * carried its subject this opened the interface dialog for everything,
	 * which for a network meant an editor for an interface of that name --
	 * and there is no interface called `OpenPC.se`. */
	const QString subject = ncfg_link_subject(rows_known, name);
	if (subject == QLatin1String("network")) {
		configure_network(name);
		return;
	}
	if (subject == QLatin1String("linkset")) {
		configure_linkset(name);
		return;
	}

	ncfg_interface_dialog dialog(connection, name, this);
	for (const ncfg_inventory_row &known : rows_known) {
		if (known.name == name && known.configured &&
		    connection->written_by_hand(QStringLiteral("interface-%1").arg(name))) {
			ncfg_show_read_only(&dialog, QStringLiteral("`interface %1`").arg(name));
			break;
		}
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	emit changed();
}

void ncfg_links_view::new_linkset()
{
	configure_linkset(QString());
}

void ncfg_links_view::make_uplink()
{
	QString error;
	if (!connection->make_uplink(&error)) {
		ncfg_box(QMessageBox::Warning, this, QStringLiteral("cable, then wifi"), error);
		emit reported(error);
		return;
	}
	emit reported(QStringLiteral("wrote the `uplink` group: the cable while one is in, the "
	    "wifi when not. netcfgd acts on it now, or at apply where it only reports drift."));
	emit changed();
	refresh();
}

void ncfg_links_view::configure_linkset(const QString &name)
{
	ncfg_linkset_dialog dialog(connection, name, this);
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	emit changed();
	/* The list itself changed -- a group is a row in it -- so this one is
	 * redrawn rather than left until something else asks. */
	refresh();
}

void ncfg_links_view::configure_network(const QString &id)
{
	/* The dialog edits a block, so it needs the block and not just its name.
	 * The document is the daemon's to hand out; asking for it here keeps this
	 * view from having to mirror every network field in its own row. */
	QList<ncfg_saved_network_row> saved;
	QString error;

	if (!connection->saved_networks(&saved, &error)) {
		emit reported(error);
		return;
	}
	for (const ncfg_saved_network_row &network : saved) {
		if (network.id != id) {
			continue;
		}
		ncfg_network_dialog dialog(connection, network, this);
		if (connection->written_by_hand(QStringLiteral("wifi-%1").arg(network.id))) {
			ncfg_show_read_only(&dialog, QStringLiteral("`network \"%1\"`").arg(network.id));
		}
		if (ncfg_exec(&dialog) != QDialog::Accepted) {
			return;
		}
		emit reported(dialog.outcome());
		emit changed();
		return;
	}
	/* A row naming a network the document no longer has: the list is one
	 * refresh behind. Say so rather than opening an empty editor, which would
	 * write the block back. */
	emit reported(QStringLiteral("no saved network called %1 any more").arg(id));
}
