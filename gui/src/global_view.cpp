/*
 * global_view.cpp -- the host-wide policy described in global_view.h.
 */
#include "global_view.h"

#include "counted.h"
#include "ncfg_connection.h"

#include <qtkit/flow_layout.h>

#include <QComboBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpacerItem>
#include <QSpinBox>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {

const char *const column_titles[] = { "setting", "value" };
constexpr int column_count = static_cast<int>(sizeof(column_titles) / sizeof(column_titles[0]));

/* This view's own drop-in. `global` takes contributions from several files
 * (0147), so writing the off switch here cannot lock out the dns tab writing
 * `50-dns` -- which is the failure that rule exists to prevent. */
const char *const drop_in_name = "50-networking";

/* The pinned country's drop-in (0296): its own file, so unpinning is
 * removing it. */
const char *const country_drop_in = "50-regdom";

/* UPnP's drop-in (0310), for the same reason: off is removing it. */
const char *const upnp_drop_in = "50-upnp";

/* Flow offload's (0319), likewise: off is the default and is removing it, so
 * the file holds a choice and never the default written out. */
const char *const offload_drop_in = "50-offload";

/* Hostname, confirm window and drift (10.902), one file each: leaving a
 * field at its default removes the file rather than writing the default out,
 * so the machine follows a later build's default (`working-practice.md`, a
 * config file records choices). */
const char *const hostname_drop_in = "50-hostname";
const char *const confirm_drop_in = "50-confirm";
const char *const drift_drop_in = "50-drift";

/* The holder's condition for UPnP (10.664 item 5), the plan's own warning in
 * the words a person deciding needs. */
const char *const upnp_warning =
    "Turn on UPnP and NAT-PMP?\n\nAny device on these networks may then open a port "
    "on this router, without asking. A compromised one can expose itself, or "
    "anything behind it, to the internet. Each device may map ports only to itself.";

} /* namespace */

/*
 * A line edit as wide as the words it shows when empty, up to a phone's width.
 * Its rows flow (10.990), and a flow gives a field the width it asks for rather
 * than the window's spare room, which cut "SE -- blank to follow the machine"
 * to "SE -- blank to foll..." on a desktop that had the room.
 */
static void wide_enough(QLineEdit *field)
{
	const int words = field->fontMetrics().horizontalAdvance(field->placeholderText());

	field->setMinimumWidth(qMin(words + 2 * field->fontMetrics().averageCharWidth() + 8, 300));
}

ncfg_global_view::ncfg_global_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection)
{
	auto *layout = new QVBoxLayout(this);

	table = new QTableWidget(0, column_count, this);
	QStringList headers;
	for (int i = 0; i < column_count; i++) {
		headers << QString::fromLatin1(column_titles[i]);
	}
	table->setHorizontalHeaderLabels(headers);
	table->verticalHeader()->setVisible(false);
	table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	table->horizontalHeader()->setStretchLastSection(true);
	layout->addWidget(table);

	auto *controls = new qtkit_flow_layout(nullptr, 0);
	networking_button = new QPushButton(this);
	networking_button->setObjectName(QStringLiteral("toggle_networking"));
	networking_button->setEnabled(false);
	controls->addWidget(networking_button);
	controls->addItem(new QSpacerItem(24, 0, QSizePolicy::Fixed, QSizePolicy::Minimum));
	country = new QLineEdit(this);
	country->setObjectName(QStringLiteral("global_country"));
	country->setPlaceholderText(QStringLiteral("SE -- blank to follow the machine"));
	country->setMaxLength(2);
	wide_enough(country);
	country->setToolTip(QStringLiteral(
	    "Pins the country whose radio rules apply. Left blank, netcfgd follows the country "
	    "the access points around it advertise, which is what a laptop that travels "
	    "wants."));
	controls->addWidget(country);
	country_button = new QPushButton(QStringLiteral("set country"), this);
	country_button->setObjectName(QStringLiteral("global_set_country"));
	controls->addWidget(country_button);
	layout->addLayout(controls);

	auto *upnp_row = new qtkit_flow_layout(nullptr, 0);
	upnp_uplink = new QLineEdit(this);
	upnp_uplink->setObjectName(QStringLiteral("global_upnp_uplink"));
	upnp_uplink->setPlaceholderText(QStringLiteral("uplink, wan0"));
	wide_enough(upnp_uplink);
	upnp_uplink->setToolTip(QStringLiteral(
	    "The interface ports are mapped on: the one facing the internet, with NAT on."));
	upnp_row->addWidget(upnp_uplink);
	upnp_lan = new QLineEdit(this);
	upnp_lan->setObjectName(QStringLiteral("global_upnp_lan"));
	upnp_lan->setPlaceholderText(QStringLiteral("LAN interfaces, lan0, lan1"));
	wide_enough(upnp_lan);
	upnp_lan->setToolTip(QStringLiteral(
	    "The interfaces whose devices may ask for a mapping."));
	upnp_row->addWidget(upnp_lan);
	upnp_button = new QPushButton(QStringLiteral("turn UPnP on"), this);
	upnp_button->setObjectName(QStringLiteral("global_toggle_upnp"));
	upnp_row->addWidget(upnp_button);
	layout->addLayout(upnp_row);

	auto *offload_row = new qtkit_flow_layout(nullptr, 0);
	offload = new QComboBox(this);
	offload->setObjectName(QStringLiteral("global_offload"));
	offload->addItem(QStringLiteral("flow offload off"), QString());
	offload->addItem(QStringLiteral("software flow offload"), QStringLiteral("software"));
	offload->addItem(QStringLiteral("hardware flow offload"), QStringLiteral("hardware"));
	offload->setToolTip(QStringLiteral(
	    "Forwarded connections skip the firewall after their first packets: faster "
	    "routing on a slow CPU. Hardware asks the network card to do it, where it can."));
	offload_row->addWidget(offload);
	offload_button = new QPushButton(QStringLiteral("set offload"), this);
	offload_button->setObjectName(QStringLiteral("global_set_offload"));
	offload_row->addWidget(offload_button);
	layout->addLayout(offload_row);

	auto *host_row = new qtkit_flow_layout(nullptr, 0);
	hostname = new QLineEdit(this);
	hostname->setObjectName(QStringLiteral("global_hostname"));
	hostname->setPlaceholderText(QStringLiteral("hostname, or dhcp -- blank leaves it alone"));
	wide_enough(hostname);
	hostname->setToolTip(QStringLiteral(
	    "The name this machine gives itself. `dhcp` takes the one the network's DHCP "
	    "server hands out. Blank: netcfgd does not touch the hostname."));
	host_row->addWidget(hostname);
	auto *hostname_button = new QPushButton(QStringLiteral("set hostname"), this);
	hostname_button->setObjectName(QStringLiteral("global_set_hostname"));
	host_row->addWidget(hostname_button);
	host_row->addItem(new QSpacerItem(24, 0, QSizePolicy::Fixed, QSizePolicy::Minimum));
	confirm = new QSpinBox(this);
	confirm->setObjectName(QStringLiteral("global_confirm"));
	confirm->setRange(0, 86400);
	confirm->setSuffix(QStringLiteral(" s"));
	confirm->setSpecialValueText(QStringLiteral("no confirm window"));
	confirm->setToolTip(QStringLiteral(
	    "Every apply waits this long for a confirmation, and puts the machine back as it "
	    "was if none comes -- the way back from a change that cut you off."));
	host_row->addWidget(confirm);
	auto *confirm_button = new QPushButton(QStringLiteral("set window"), this);
	confirm_button->setObjectName(QStringLiteral("global_set_confirm"));
	host_row->addWidget(confirm_button);
	host_row->addItem(new QSpacerItem(24, 0, QSizePolicy::Fixed, QSizePolicy::Minimum));
	drift = new QComboBox(this);
	drift->setObjectName(QStringLiteral("global_on_drift"));
	drift->addItem(QStringLiteral("on drift: default (reconcile)"), QString());
	drift->addItem(QStringLiteral("on drift: reconcile -- put it back"), QStringLiteral("reconcile"));
	drift->addItem(QStringLiteral("on drift: report -- say so, change nothing"),
	    QStringLiteral("report"));
	drift->addItem(QStringLiteral("on drift: ignore -- do not look"), QStringLiteral("ignore"));
	drift->setToolTip(QStringLiteral(
	    "What netcfgd does when something else changes what it configured. An interface "
	    "may say otherwise for itself."));
	host_row->addWidget(drift);
	auto *drift_button = new QPushButton(QStringLiteral("set"), this);
	drift_button->setObjectName(QStringLiteral("global_set_drift"));
	host_row->addWidget(drift_button);
	layout->addLayout(host_row);

	note = new QLabel(this);
	note->setObjectName(QStringLiteral("global_note"));
	note->setWordWrap(true);
	layout->addWidget(note);

	connect(networking_button, &QPushButton::clicked, this,
	    &ncfg_global_view::toggle_networking);
	connect(country_button, &QPushButton::clicked, this, &ncfg_global_view::set_country);
	connect(upnp_button, &QPushButton::clicked, this, &ncfg_global_view::toggle_upnp);
	connect(offload_button, &QPushButton::clicked, this, &ncfg_global_view::set_offload);
	connect(hostname_button, &QPushButton::clicked, this, &ncfg_global_view::set_hostname);
	connect(confirm_button, &QPushButton::clicked, this, &ncfg_global_view::set_confirm);
	connect(drift_button, &QPushButton::clicked, this, &ncfg_global_view::set_drift);
}

void ncfg_global_view::refresh()
{
	ncfg_globals globals;
	QString error;

	if (!connection->globals(&globals, &error)) {
		table->setRowCount(0);
		networking_button->setEnabled(false);
		note->setText(error);
		emit reported(error);
		return;
	}

	networking_on = globals.networking != QStringLiteral("off");
	networking_button->setText(networking_on ? QStringLiteral("turn networking off")
	                                         : QStringLiteral("turn networking on"));
	networking_button->setEnabled(true);
	country->setText(globals.regdom);
	/* Pinned by this tab's file, which is the one a blank removes. A country
	 * pinned somewhere else is shown and can be overridden here -- a later
	 * file wins a scalar -- but not unpinned from here. */
	QList<ncfg_config_row> files;
	pinned = false;
	upnp_ours = false;
	offload_ours = false;
	hostname_ours = false;
	confirm_ours = false;
	drift_ours = false;
	if (connection->configs(&files, nullptr)) {
		for (const ncfg_config_row &file : files) {
			pinned = pinned || file.name == QLatin1String(country_drop_in);
			upnp_ours = upnp_ours || file.name == QLatin1String(upnp_drop_in);
			offload_ours = offload_ours || file.name == QLatin1String(offload_drop_in);
			hostname_ours = hostname_ours || file.name == QLatin1String(hostname_drop_in);
			confirm_ours = confirm_ours || file.name == QLatin1String(confirm_drop_in);
			drift_ours = drift_ours || file.name == QLatin1String(drift_drop_in);
		}
	}
	/* `none` and `from_dhcp` are the policy's words; the field takes a name
	 * or `dhcp`, as the configuration does. */
	if (globals.hostname == QLatin1String("from_dhcp")) {
		hostname->setText(QStringLiteral("dhcp"));
	} else if (globals.hostname == QLatin1String("none")) {
		hostname->clear();
	} else {
		hostname->setText(globals.hostname);
	}
	confirm->setValue(globals.confirm);
	/* Absent reads as `reconcile`, so the default entry stands for it unless
	 * this tab's file chose it or another file chose something else. */
	drift->setCurrentIndex(drift_ours || globals.on_drift != QLatin1String("reconcile")
	        ? qMax(0, drift->findData(globals.on_drift))
	        : 0);
	offload->setCurrentIndex(qMax(0, offload->findData(globals.flow_offload)));
	upnp_on = !globals.upnp_uplink.isEmpty();
	upnp_button->setText(upnp_on ? QStringLiteral("turn UPnP off")
	                             : QStringLiteral("turn UPnP on"));
	upnp_uplink->setText(globals.upnp_uplink);
	upnp_lan->setText(globals.upnp_lan);
	upnp_uplink->setEnabled(!upnp_on);
	upnp_lan->setEnabled(!upnp_on);

	/* Named rather than numbered, so a row means the same thing after
	 * somebody adds one above it. */
	const QPair<QString, QString> rows[] = {
		{ QStringLiteral("networking"), globals.networking },
		{ QStringLiteral("profile"),
		    globals.profile.isEmpty() ? QStringLiteral("none chosen") : globals.profile },
		{ QStringLiteral("hostname"),
		    globals.hostname.isEmpty() ? QStringLiteral("not managed") : globals.hostname },
		{ QStringLiteral("country"),
		    globals.regdom.isEmpty() ? QStringLiteral("follows the machine")
		                             : QStringLiteral("%1, pinned").arg(globals.regdom) },
		{ QStringLiteral("UPnP and NAT-PMP"),
		    upnp_on ? QStringLiteral("on: mapped on %1, for %2")
		                  .arg(globals.upnp_uplink, globals.upnp_lan)
		            : QStringLiteral("off") },
		{ QStringLiteral("flow offload"),
		    globals.flow_offload.isEmpty() ? QStringLiteral("off") : globals.flow_offload },
		{ QStringLiteral("on drift"), globals.on_drift },
		{ QStringLiteral("confirm window"),
		    globals.confirm ? ncfg_counted(globals.confirm, "second", "seconds")
		                    : QStringLiteral("none") },
		{ QStringLiteral("view"), globals.control_view },
		{ QStringLiteral("laptop"), globals.control_laptop },
		{ QStringLiteral("root"), globals.control_root },
		{ QStringLiteral("view, remotely"),
		    globals.remote_view ? QStringLiteral("yes") : QStringLiteral("no") },
		{ QStringLiteral("laptop, remotely"),
		    globals.remote_laptop ? QStringLiteral("yes") : QStringLiteral("no") },
		{ QStringLiteral("root, remotely"),
		    globals.remote_root ? QStringLiteral("yes") : QStringLiteral("no") },
	};
	constexpr int row_count = static_cast<int>(sizeof(rows) / sizeof(rows[0]));

	/*
	 * **And every port UPnP has opened**, one row each (10.675): these are
	 * openings in the firewall that no document wrote, so a person who
	 * turned UPnP on can see what their devices asked for. Only while it is
	 * on; a read that fails costs these rows and nothing else.
	 */
	QList<ncfg_mapping_row> mapped;
	if (upnp_on) {
		(void)connection->upnp_mappings(&mapped, nullptr);
	}

	table->setRowCount(row_count + static_cast<int>(mapped.size()));
	for (int row = 0; row < row_count; row++) {
		table->setItem(row, 0, new QTableWidgetItem(rows[row].first));
		table->setItem(row, 1, new QTableWidgetItem(rows[row].second));
	}
	for (int at = 0; at < static_cast<int>(mapped.size()); at++) {
		const ncfg_mapping_row &one = mapped.at(at);
		QString reaches = QStringLiteral("%1:%2").arg(one.address).arg(one.internal_port);

		if (!one.description.isEmpty()) {
			reaches += QStringLiteral(", for \"%1\"").arg(one.description);
		}
		table->setItem(row_count + at, 0,
		    new QTableWidgetItem(QStringLiteral("mapped %1 %2")
		                             .arg(one.protocol)
		                             .arg(one.external_port)));
		table->setItem(row_count + at, 1, new QTableWidgetItem(reaches));
	}
	table->resizeColumnsToContents();
	table->horizontalHeader()->setStretchLastSection(true);

	note->setText(QStringLiteral(
	    "`view`, `laptop` and `root` are who may ask this machine to do what, and "
	    "each includes the ones before it. `root` is root: whoever may change the "
	    "routes and resolvers chooses where this machine's traffic goes. "
	    "The dns settings are on their own tab: several files may contribute to the "
	    "`global` block, which is what stops two tools locking each other out."));
	emit reported(networking_on ? QStringLiteral("networking is on")
	                            : QStringLiteral("networking is off"));
}

void ncfg_global_view::toggle_networking()
{
	/* **Asked first, and this is the largest thing in the program.** Turning
	 * networking off disables every interface in the document -- links down,
	 * addresses withdrawn -- and the daemon reconciles on its own, so writing
	 * it is the change. Over a remote connection it takes the link away and
	 * nothing will bring it back from here. */
	const QString what =
	    networking_on
	        ? QStringLiteral("Turn this machine's networking off?\n\nEvery interface is "
	                         "disabled: links down, addresses withdrawn. Over a remote "
	                         "connection this takes the link away and you will not be "
	                         "able to turn it back on from here.")
	        : QStringLiteral("Turn this machine's networking back on?\n\nThe interfaces "
	                         "the configuration describes are brought back up.");
	const QMessageBox::StandardButton answer =
	    QMessageBox::question(this, QStringLiteral("netcfgd"), what,
	        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
	if (answer != QMessageBox::Yes) {
		return;
	}

	/* Written as the whole block this drop-in owns. `off` is spelled out and
	 * `on` is written explicitly rather than by deleting the file, so that
	 * what is in force is legible in the configuration rather than being the
	 * absence of something. */
	const QString text =
	    QStringLiteral("global {\n\tnetworking = \"%1\"\n}\n")
	        .arg(networking_on ? QStringLiteral("off") : QStringLiteral("on"));

	QString error;
	if (!connection->config_put(QString::fromLatin1(drop_in_name), text, true, &error)) {
		QMessageBox::warning(this, QStringLiteral("netcfgd"), error);
		emit reported(error);
		return;
	}

	emit reported(QStringLiteral("wrote %1: networking is now \"%2\". netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	        .arg(QString::fromLatin1(drop_in_name),
	            networking_on ? QStringLiteral("off") : QStringLiteral("on")));
	emit changed();
	refresh();
}

void ncfg_global_view::set_country()
{
	const QString chosen = country->text().trimmed().toUpper();
	QString       error;

	if (chosen.isEmpty()) {
		if (!pinned) {
			emit reported(QStringLiteral("no country is pinned from here: the machine "
			                             "already follows what it hears, unless another "
			                             "file pins one"));
			return;
		}
		if (!connection->config_delete(QString::fromLatin1(country_drop_in), &error)) {
			emit reported(error);
			return;
		}
		emit reported(QStringLiteral("removed %1: the country follows the machine. Run "
		                             "apply to make the machine match it.")
		        .arg(QString::fromLatin1(country_drop_in)));
		emit changed();
		refresh();
		return;
	}
	/* Two letters, as ISO 3166 spells a country and the kernel takes it;
	 * the compiler says the rest, `00` included. */
	if (chosen.size() != 2 || !chosen.at(0).isLetterOrNumber() ||
	    !chosen.at(1).isLetterOrNumber()) {
		emit reported(QStringLiteral("a country is two letters, SE or US"));
		return;
	}
	const QString text = QStringLiteral("global {\n\tregdom = \"%1\"\n}\n").arg(chosen);
	if (!connection->config_put(QString::fromLatin1(country_drop_in), text, true, &error)) {
		emit reported(error);
		return;
	}
	emit reported(QStringLiteral("wrote %1: the country is pinned to %2. netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	        .arg(QString::fromLatin1(country_drop_in), chosen));
	emit changed();
	refresh();
}

void ncfg_global_view::toggle_upnp()
{
	/* **On is asked, off is not.** Turning it on is what opens the router;
	 * turning it off takes away mappings clients asked for, which they ask
	 * for again where they still want them. */
	if (!upnp_on) {
		/* The fields first, then the question (10.787): asked the other
		 * way, somebody agreed to open their router and was told only then
		 * that the form was not filled in. */
		if (upnp_uplink->text().trimmed().isEmpty() ||
		    upnp_lan->text().split(QLatin1Char(','), Qt::SkipEmptyParts).isEmpty() ||
		    upnp_lan->text().trimmed().isEmpty()) {
			emit reported(QStringLiteral("UPnP needs the uplink it maps on and at least one "
			                             "LAN interface"));
			return;
		}
		const QMessageBox::StandardButton answer = QMessageBox::question(this,
		    QStringLiteral("netcfgd"), QString::fromLatin1(upnp_warning),
		    QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
		if (answer != QMessageBox::Yes) {
			return;
		}
	}
	write_upnp();
}

void ncfg_global_view::write_upnp()
{
	QString error;

	if (upnp_on) {
		if (!upnp_ours) {
			emit reported(QStringLiteral("UPnP is turned on by another file than %1, so "
			                             "it is turned off in that file")
			        .arg(QString::fromLatin1(upnp_drop_in)));
			return;
		}
		if (!connection->config_delete(QString::fromLatin1(upnp_drop_in), &error)) {
			emit reported(error);
			return;
		}
		emit reported(QStringLiteral("removed %1: UPnP is off. netcfgd puts it in effect itself; Apply... shows anything it holds back.")
		        .arg(QString::fromLatin1(upnp_drop_in)));
		emit changed();
		refresh();
		return;
	}

	const QString uplink = upnp_uplink->text().trimmed();
	QStringList lans;
	for (const QString &part : upnp_lan->text().split(QLatin1Char(','))) {
		const QString name = part.trimmed();
		if (!name.isEmpty()) {
			lans << QStringLiteral("\"%1\"").arg(name);
		}
	}
	if (uplink.isEmpty() || lans.isEmpty()) {
		emit reported(QStringLiteral("UPnP needs the uplink it maps on and at least one "
		                             "LAN interface"));
		return;
	}
	/* Names go in as typed; a quote or a name with no interface block is the
	 * compiler's to refuse, and its sentence is what comes back. */
	const QString text =
	    QStringLiteral("global {\n\tupnp {\n\t\tlan = [%1]\n\t\tuplink = \"%2\"\n\t}\n}\n")
	        .arg(lans.join(QStringLiteral(", ")), uplink);
	if (!connection->config_put(QString::fromLatin1(upnp_drop_in), text, true, &error)) {
		note->setText(error);
		emit reported(error);
		return;
	}
	emit reported(QStringLiteral("wrote %1: UPnP is on, mapped on %2. netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	        .arg(QString::fromLatin1(upnp_drop_in), uplink));
	emit changed();
	refresh();
}

void ncfg_global_view::set_offload()
{
	const QString chosen = offload->currentData().toString();
	QString       error;

	/* **Off is the absence of this tab's file**, not `flow_offload` written
	 * as anything: there is no word for off, and a file holding the default
	 * would pin it. Another file's choice is shown and can be overridden
	 * here -- a later file wins a scalar -- but not removed from here. */
	if (chosen.isEmpty()) {
		if (!offload_ours) {
			emit reported(QStringLiteral("flow offload is not turned on from here; another "
			                             "file turns it on, or it is already off"));
			return;
		}
		if (!connection->config_delete(QString::fromLatin1(offload_drop_in), &error)) {
			emit reported(error);
			return;
		}
		emit reported(QStringLiteral("removed %1: flow offload is off. netcfgd puts it in "
		                             "effect itself; Apply... shows anything it holds back.")
		        .arg(QString::fromLatin1(offload_drop_in)));
		emit changed();
		refresh();
		return;
	}
	const QString text =
	    QStringLiteral("global {\n\tflow_offload = \"%1\"\n}\n").arg(chosen);
	if (!connection->config_put(QString::fromLatin1(offload_drop_in), text, true, &error)) {
		emit reported(error);
		return;
	}
	emit reported(QStringLiteral("wrote %1: %2 flow offload. netcfgd puts it in effect "
	                             "itself; Apply... shows anything it holds back.")
	        .arg(QString::fromLatin1(offload_drop_in), chosen));
	emit changed();
	refresh();
}

void ncfg_global_view::write_choice(const char *file, bool ours, const char *key,
    const QString &value, const QString &said)
{
	QString error;

	if (value.isEmpty()) {
		if (!ours) {
			emit reported(QStringLiteral("%1 is not chosen from here; another file chooses it, "
			                             "or it already follows the default")
			        .arg(QString::fromLatin1(key)));
			return;
		}
		if (!connection->config_delete(QString::fromLatin1(file), &error)) {
			emit reported(error);
			return;
		}
		emit reported(QStringLiteral("removed %1: %2. netcfgd puts it in effect itself; "
		                             "Apply... shows anything it holds back.")
		        .arg(QString::fromLatin1(file), said));
		emit changed();
		refresh();
		return;
	}
	const QString text =
	    QStringLiteral("global {\n\t%1 = %2\n}\n").arg(QString::fromLatin1(key), value);
	if (!connection->config_put(QString::fromLatin1(file), text, true, &error)) {
		/* The compiler's sentence: a hostname it will not take says why. */
		note->setText(error);
		emit reported(error);
		return;
	}
	emit reported(QStringLiteral("wrote %1: %2. netcfgd puts it in effect itself; Apply... "
	                             "shows anything it holds back.")
	        .arg(QString::fromLatin1(file), said));
	emit changed();
	refresh();
}

void ncfg_global_view::set_hostname()
{
	const QString name = hostname->text().trimmed();

	/* A quote would end the string early; anything else is the compiler's
	 * to refuse, and its sentence comes back. */
	if (name.contains(QLatin1Char('"')) || name.contains(QLatin1Char('\\'))) {
		emit reported(QStringLiteral("a hostname is letters, digits, hyphens and dots"));
		return;
	}
	write_choice(hostname_drop_in, hostname_ours, "hostname",
	    name.isEmpty() ? QString() : QStringLiteral("\"%1\"").arg(name),
	    name.isEmpty() ? QStringLiteral("netcfgd leaves the hostname alone")
	                   : QStringLiteral("the hostname is %1").arg(name));
}

void ncfg_global_view::set_confirm()
{
	const int seconds = confirm->value();

	write_choice(confirm_drop_in, confirm_ours, "confirm",
	    seconds ? QString::number(seconds) : QString(),
	    seconds ? QStringLiteral("every apply waits %1 for a confirmation")
	                  .arg(ncfg_counted(seconds, "second", "seconds"))
	            : QStringLiteral("no confirm window"));
}

void ncfg_global_view::set_drift()
{
	const QString chosen = drift->currentData().toString();

	write_choice(drift_drop_in, drift_ours, "on_drift",
	    chosen.isEmpty() ? QString() : QStringLiteral("\"%1\"").arg(chosen),
	    chosen.isEmpty() ? QStringLiteral("drift follows the default")
	                     : QStringLiteral("on drift, %1").arg(chosen));
}
