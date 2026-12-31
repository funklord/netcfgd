/*
 * global_view.cpp -- the host-wide policy described in global_view.h.
 */
#include "global_view.h"
#include "in_window.h"
#include "word_checks.h"
#include "choice_edit.h"

#include "counted.h"
#include "layout.h"
#include "ncfg_connection.h"

#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpacerItem>
#include <QRadioButton>
#include <QSpinBox>
#include <QStyle>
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
/* mDNS between networks (10.1176), likewise. */
const char *const mdns_drop_in = "50-mdns";
/* A provider's television (10.1178), likewise. */
const char *const iptv_drop_in = "50-iptv";
/* The uplink's /64 shared with the LANs (10.1179), likewise. */
const char *const relay_drop_in = "50-ipv6-relay";

/* Hostname, confirm window and drift (10.902), one file each: leaving a
 * field at its default removes the file rather than writing the default out,
 * so the machine follows a later build's default (`working-practice.md`, a
 * config file records choices). */
const char *const hostname_drop_in = "50-hostname";
const char *const confirm_drop_in = "50-confirm";
const char *const drift_drop_in = "50-drift";
/* Locks (10.550) and what counts as connected (0243), likewise. */
const char *const locked_drop_in = "50-locked";
const char *const connectivity_drop_in = "50-connectivity";
/* What keeps a link from being cut (10.1042), likewise. */
const char *const in_use_drop_in = "50-in-use";

/* One of `in_use`'s three choices: the default, which follows the build and
 * says what that is today, then on and off, which survive a change of it. */
QComboBox *in_use_choice(QWidget *parent, const QString &name, const QString &what,
                         const QString &tip)
{
	auto *box = new qtkit_combo_box(parent);

	box->setObjectName(name);
	box->addItem(QStringLiteral("%1: default (kept)").arg(what), -1);
	box->addItem(QStringLiteral("%1: kept").arg(what), 1);
	box->addItem(QStringLiteral("%1: not kept").arg(what), 0);
	box->setToolTip(tip);
	return box;
}

/* The holder's condition for UPnP (10.664 item 5), the plan's own warning in
 * the words a person deciding needs. */
const char *const upnp_warning =
    "Turn on UPnP and NAT-PMP?\n\nAny device on these networks may then open a port "
    "on this router, without asking. A compromised one can expose itself, or "
    "anything behind it, to the internet. Each device may map ports only to itself.";

/* What `requires` says, in the words the chooser below the table uses. No key is
 * the default, a default route: the table said ", not counting ..." for it,
 * an empty word before the comma. */
QString connected_by(const QString &requires_)
{
	if (requires_.isEmpty() || requires_ == QLatin1String("route")) {
		return ncfg_global_view::tr("a default route");
	}
	if (requires_ == QLatin1String("probe")) {
		return ncfg_global_view::tr("a probe that answered");
	}
	if (requires_ == QLatin1String("address")) {
		return ncfg_global_view::tr("an address");
	}
	return requires_;
}

} /* namespace */

ncfg_global_view::ncfg_global_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "global", [this](const QString &said) { emit reported(said); })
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
	country = ncfg_country_choice(this);
	country->setObjectName(QStringLiteral("global_country"));
	country->setPlaceholderText(tr("SE -- blank to follow the machine"));
	ncfg_wide_enough(country->lineEdit());
	/* The box as wide as its line wants: the line's minimum alone left the box
	 * at two letters' width, which cut the words to "SE -- blar". */
	country->setMinimumWidth(country->lineEdit()->minimumWidth() +
	                         country->style()->pixelMetric(QStyle::PM_ScrollBarExtent) + 8);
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
	/* Said, since the row is a field, a row of boxes and a button with nothing
	 * to tell a person what the boxes are for. */
	auto *upnp_words = new QLabel(tr("UPnP and NAT-PMP, mapped on"), this);
	upnp_row->addWidget(upnp_words);
	/* The machine's links offered (choice_edit.h), once the tab's read has them:
	 * read here, on the window's thread, they were three statuses of the host
	 * before the window could show -- 24 calls of a phone's host one after
	 * another, 10 s of a window not yet there (10.1122). */
	upnp_uplink = new qtkit_choice_edit(QStringList(), this);
	upnp_uplink->setObjectName(QStringLiteral("global_upnp_uplink"));
	upnp_uplink->setPlaceholderText(tr("uplink, wan0"));
	ncfg_wide_enough(upnp_uplink->lineEdit());
	upnp_uplink->setMinimumWidth(upnp_uplink->lineEdit()->minimumWidth() +
	                             upnp_uplink->style()->pixelMetric(QStyle::PM_ScrollBarExtent) + 8);
	upnp_words->setBuddy(upnp_uplink);
	upnp_uplink->setToolTip(QStringLiteral(
	    "The interface ports are mapped on: the one facing the internet, with NAT on."));
	upnp_row->addWidget(upnp_uplink);
	/* The LAN interfaces, ticked (word_checks.h), from the tab's read too. */
	upnp_lan = new ncfg_word_checks(QStringList(), QStringLiteral("global_upnp_lan"), this);
	upnp_lan->setToolTip(QStringLiteral(
	    "The interfaces whose devices may ask for a mapping."));
	upnp_button = new QPushButton(tr("turn UPnP on"), this);
	upnp_button->setObjectName(QStringLiteral("global_toggle_upnp"));
	upnp_row->addWidget(upnp_button);
	layout->addLayout(upnp_row);
	/* **A line of its own, not a piece of the row**: a flow lays a piece out at
	 * its one-line height, so the boxes inside it that wrapped were cut, and a
	 * phone showed bond0 to erspan0 and no eth0 at all. The box layout asks the
	 * boxes how tall they are at the width they get. */
	upnp_lan_row = new QHBoxLayout;
	auto *upnp_lan_words = new QLabel(tr("for devices on"), this);
	upnp_lan_words->setAlignment(Qt::AlignLeft | Qt::AlignTop);
	upnp_lan_row->addWidget(upnp_lan_words, 0, Qt::AlignTop);
	upnp_lan_row->addWidget(upnp_lan, 1);
	layout->addLayout(upnp_lan_row);

	/* mDNS between networks (10.1176), in the words of what it is for: the boxes on a
	 * line of their own, for the reason above. */
	auto *mdns_head = new qtkit_flow_layout(nullptr, 0);
	mdns_head->addWidget(new QLabel(tr("Printers, televisions and speakers found from the other "
	                                   "networks too"), this));
	auto *mdns_button = new QPushButton(tr("set networks"), this);
	mdns_button->setObjectName(QStringLiteral("global_set_mdns"));
	mdns_head->addWidget(mdns_button);
	layout->addLayout(mdns_head);
	mdns_row = new QHBoxLayout;
	auto *mdns_words = new QLabel(tr("between"), this);
	mdns_words->setAlignment(Qt::AlignLeft | Qt::AlignTop);
	mdns_row->addWidget(mdns_words, 0, Qt::AlignTop);
	mdns_between = new ncfg_word_checks(QStringList(), QStringLiteral("global_mdns"), this);
	mdns_between->setToolTip(tr("mDNS, which AirPlay, Chromecast and network printers are found by, is "
	                            "carried between the networks ticked. What each offers is then seen on "
	                            "all of them; whether one may connect is still the firewall's."));
	mdns_row->addWidget(mdns_between, 1);
	layout->addLayout(mdns_row);
	connect(mdns_button, &QPushButton::clicked, this, &ncfg_global_view::set_mdns);

	/* A provider's television (10.1178): where it comes in, and where the boxes are. */
	add_between(layout, &iptv, QStringLiteral("iptv"), tr("Television from the provider, by"),
	    tr("not carried"),
	    tr("The link the provider sends television by, as multicast: the internet's, "
	       "or one beside it. Empty for no television."),
	    tr("set television"), tr("to boxes on"),
	    tr("The networks with a set-top box or a television. A channel is sent only to "
	       "those where it is watched."));
	connect(iptv.button, &QPushButton::clicked, this, &ncfg_global_view::set_iptv);
	/* The /64 of an uplink where no prefix is delegated (10.1179). */
	add_between(layout, &relay, QStringLiteral("ipv6_relay"), tr("IPv6 where the provider gives one "
	                                                             "network only, of"),
	    tr("not shared"),
	    tr("The link to the internet, where the provider hands out no prefix for the networks "
	       "behind this router: a mobile connection, or a router behind another. Their hosts "
	       "then take addresses in the link's own network. Empty where each has its own."),
	    tr("set IPv6"), tr("to hosts on"), tr("The networks whose hosts are to have IPv6 that way."));
	connect(relay.button, &QPushButton::clicked, this, &ncfg_global_view::set_ipv6_relay);

	auto *offload_row = new qtkit_flow_layout(nullptr, 0);
	offload = new qtkit_combo_box(this);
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

	/* **Locks** (10.550): subjects a plan may not change, `mtu:eth0`. */
	auto *locked_row = new qtkit_flow_layout(nullptr, 0);
	locked = new QLineEdit(this);
	locked->setObjectName(QStringLiteral("global_locked"));
	locked->setPlaceholderText(QStringLiteral("mtu:eth0 -- what no plan may change; blank "
	                                          "for nothing"));
	ncfg_wide_enough(locked);
	locked->setToolTip(QStringLiteral(
	    "Each a subject the plan names, such as mtu:eth0 or addr:eth0/192.0.2.5/24. A plan "
	    "that would change one is refused until it is taken off this list."));
	locked_row->addWidget(locked);
	auto *locked_button = new QPushButton(QStringLiteral("set locks"), this);
	locked_button->setObjectName(QStringLiteral("global_set_locked"));
	locked_row->addWidget(locked_button);
	layout->addLayout(locked_row);

	/* **What counts as connected** (0243): for the tray, `ncfg wait-online`
	 * and the estate. */
	auto *connectivity_row = new qtkit_flow_layout(nullptr, 0);
	connectivity_requires = new qtkit_combo_box(this);
	connectivity_requires->setObjectName(QStringLiteral("global_connectivity_requires"));
	connectivity_requires->addItem(QStringLiteral("connected: default (a default route)"),
	    QString());
	connectivity_requires->addItem(QStringLiteral("connected: a default route"),
	    QStringLiteral("route"));
	connectivity_requires->addItem(QStringLiteral("connected: a probe that answered"),
	    QStringLiteral("probe"));
	connectivity_requires->addItem(QStringLiteral("connected: an address is enough"),
	    QStringLiteral("address"));
	connectivity_row->addWidget(connectivity_requires);
	connectivity_ignore = new QLineEdit(this);
	connectivity_ignore->setObjectName(QStringLiteral("global_connectivity_ignore"));
	ncfg_wide_enough(connectivity_ignore);
	connectivity_ignore->setToolTip(QStringLiteral(
	    "Interfaces that never count, by name or pattern, such as docker* veth*. Blank "
	    "follows the built-in list of container and virtual links."));
	connectivity_row->addWidget(connectivity_ignore);
	auto *connectivity_button = new QPushButton(QStringLiteral("set connectivity"), this);
	connectivity_button->setObjectName(QStringLiteral("global_set_connectivity"));
	connectivity_row->addWidget(connectivity_button);
	layout->addLayout(connectivity_row);
	connect(locked_button, &QPushButton::clicked, this, &ncfg_global_view::set_locked);
	connect(connectivity_button, &QPushButton::clicked, this,
	    &ncfg_global_view::set_connectivity);

	/* What keeps a link from being cut (10.1042): a change that would take
	 * one down waits for `--allow-disruption`, as a guard's does. */
	auto *in_use_row = new qtkit_flow_layout(nullptr, 0);
	in_use_nfs = in_use_choice(this, QStringLiteral("global_in_use_nfs"),
	    QStringLiteral("NFS links"),
	    QStringLiteral("A link NFS clients use, or a mounted share comes over, is not cut; "
	                   "a mounted share also holds its server up."));
	in_use_ssh = in_use_choice(this, QStringLiteral("global_in_use_ssh"),
	    QStringLiteral("ssh links"),
	    QStringLiteral("The link an ssh session to this machine comes over is not cut. It "
	                   "holds nothing up: the machine can still be shut down."));
	in_use_estate = in_use_choice(this, QStringLiteral("global_in_use_estate"),
	    QStringLiteral("operator links"),
	    QStringLiteral("The link an operator of the estate reaches this machine by is not cut "
	                   "for ten minutes after they last changed it."));
	in_use_row->addWidget(in_use_nfs);
	in_use_row->addWidget(in_use_ssh);
	in_use_row->addWidget(in_use_estate);
	auto *in_use_button = new QPushButton(QStringLiteral("set in use"), this);
	in_use_button->setObjectName(QStringLiteral("global_set_in_use"));
	in_use_row->addWidget(in_use_button);
	layout->addLayout(in_use_row);
	connect(in_use_button, &QPushButton::clicked, this, &ncfg_global_view::set_in_use);

	auto *host_row = new qtkit_flow_layout(nullptr, 0);
	/* Three answers, and only the third takes text. */
	hostname_none = new qtkit_wrapping_radio(QStringLiteral("hostname left alone"), this);
	hostname_none->setObjectName(QStringLiteral("global_hostname_none"));
	hostname_dhcp = new qtkit_wrapping_radio(QStringLiteral("from DHCP"), this);
	hostname_dhcp->setObjectName(QStringLiteral("global_hostname_dhcp"));
	hostname_dhcp->setToolTip(QStringLiteral("the name the network's DHCP server hands out"));
	hostname_static = new qtkit_wrapping_radio(QStringLiteral("named"), this);
	hostname_static->setObjectName(QStringLiteral("global_hostname_static"));
	hostname_none->setChecked(true);
	hostname = new QLineEdit(this);
	hostname->setObjectName(QStringLiteral("global_hostname"));
	hostname->setPlaceholderText(QStringLiteral("gateway.home"));
	ncfg_wide_enough(hostname);
	hostname->setToolTip(QStringLiteral("The name this machine gives itself."));
	hostname->setEnabled(false);
	connect(hostname_static, &QRadioButton::toggled, hostname, &QWidget::setEnabled);
	host_row->addWidget(hostname_none);
	host_row->addWidget(hostname_dhcp);
	host_row->addWidget(hostname_static);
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
	drift = new qtkit_combo_box(this);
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

/* What the global tab read, off the window's thread (10.1110). */
struct ncfg_global_read {
	bool                    ok = false;
	ncfg_globals            globals;
	QString                 error;
	bool                    files_ok = false;
	QList<ncfg_config_row>  files;
	QList<ncfg_mapping_row> mapped;
	/* UPnP's choices: the machine's links, and for its LAN those and the
	 * interfaces the document declares, so a router configured before its card
	 * is in can still name one. Both from one status, the read's (10.1122). */
	QStringList             links;
	QStringList             lans;
};

void ncfg_global_view::refresh()
{
	read.start<ncfg_global_read>(QString(), [](ncfg_connection &reader) {
		ncfg_global_read got;

		got.ok = reader.globals(&got.globals, &got.error);
		if (!got.ok) {
			return got;
		}
		got.files_ok = reader.configs(&got.files, nullptr);
		/*
		 * **And every port UPnP has opened**, one row each (10.675): these
		 * are openings in the firewall that no document wrote, so a person
		 * who turned UPnP on can see what their devices asked for. Only
		 * while it is on; a read that fails costs these rows and nothing
		 * else.
		 */
		if (!got.globals.upnp_uplink.isEmpty()) {
			(void)reader.upnp_mappings(&got.mapped, nullptr);
		}
		got.links = reader.link_names();
		got.lans = got.links;
		{
			QList<ncfg_inventory_row> rows;
			QString                   ignored;

			if (reader.inventory(&rows, &ignored)) {
				for (const ncfg_inventory_row &row : rows) {
					if (row.subject == QLatin1String("interface") && !got.lans.contains(row.name)) {
						got.lans << row.name;
					}
				}
			}
		}
		return got;
	}, [this](const ncfg_global_read &got) { show_globals(got); });
}

void ncfg_global_view::show_globals(const ncfg_global_read &got)
{
	const ncfg_globals &globals = got.globals;
	const QString      &error = got.error;

	if (!got.ok) {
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
	const QList<ncfg_config_row> &files = got.files;
	pinned = false;
	upnp_ours = false;
	offload_ours = false;
	mdns_ours = false;
	iptv.ours = false;
	relay.ours = false;
	hostname_ours = false;
	confirm_ours = false;
	drift_ours = false;
	locked_ours = false;
	connectivity_ours = false;
	in_use_ours = false;
	if (got.files_ok) {
		for (const ncfg_config_row &file : files) {
			pinned = pinned || file.name == QLatin1String(country_drop_in);
			upnp_ours = upnp_ours || file.name == QLatin1String(upnp_drop_in);
			mdns_ours = mdns_ours || file.name == QLatin1String(mdns_drop_in);
			iptv.ours = iptv.ours || file.name == QLatin1String(iptv_drop_in);
			relay.ours = relay.ours || file.name == QLatin1String(relay_drop_in);
			offload_ours = offload_ours || file.name == QLatin1String(offload_drop_in);
			hostname_ours = hostname_ours || file.name == QLatin1String(hostname_drop_in);
			confirm_ours = confirm_ours || file.name == QLatin1String(confirm_drop_in);
			drift_ours = drift_ours || file.name == QLatin1String(drift_drop_in);
			locked_ours = locked_ours || file.name == QLatin1String(locked_drop_in);
			connectivity_ours = connectivity_ours ||
			                    file.name == QLatin1String(connectivity_drop_in);
			in_use_ours = in_use_ours || file.name == QLatin1String(in_use_drop_in);
		}
	}
	/* `none` and `from_dhcp` are the policy's words; the field takes a name
	 * or `dhcp`, as the configuration does. */
	if (globals.hostname == QLatin1String("from_dhcp")) {
		hostname_dhcp->setChecked(true);
		hostname->clear();
	} else if (globals.hostname == QLatin1String("none") || globals.hostname.isEmpty()) {
		hostname_none->setChecked(true);
		hostname->clear();
	} else {
		hostname_static->setChecked(true);
		hostname->setText(globals.hostname);
	}
	confirm->setValue(globals.confirm);
	/* Absent reads as `reconcile`, so the default entry stands for it unless
	 * this tab's file chose it or another file chose something else. */
	drift->setCurrentIndex(drift_ours || globals.on_drift != QLatin1String("reconcile")
	        ? qMax(0, drift->findData(globals.on_drift))
	        : 0);
	offload->setCurrentIndex(qMax(0, offload->findData(globals.flow_offload)));
	locked->setText(globals.locked.join(QLatin1Char(' ')));
	/* The default entries stand for what no file chose, as the drift's
	 * does; the built-in list shows greyed where it is followed. */
	connectivity_requires->setCurrentIndex(connectivity_ours
	        ? qMax(0, connectivity_requires->findData(globals.connectivity_requires))
	        : 0);
	connectivity_ignore->setText(connectivity_ours ? globals.connectivity_ignore.join(
	                                                     QLatin1Char(' '))
	                                               : QString());
	/* The document carries the list only where one was written; blank
	 * follows the build's. */
	connectivity_ignore->setPlaceholderText(globals.connectivity_ignore.isEmpty()
	        ? tr("docker* veth* -- blank follows the built-in list")
	        : globals.connectivity_ignore.join(QLatin1Char(' ')));
	/* Measured again now that it has words: in the constructor it had none,
	 * and the field was cut to "docker* veth* -- ...". */
	ncfg_wide_enough(connectivity_ignore);
	/* Each shows the choice the document makes, wherever it was written; no
	 * choice is the default entry. */
	in_use_nfs->setCurrentIndex(qMax(0, in_use_nfs->findData(globals.in_use_nfs)));
	in_use_ssh->setCurrentIndex(qMax(0, in_use_ssh->findData(globals.in_use_ssh)));
	in_use_estate->setCurrentIndex(qMax(0, in_use_estate->findData(globals.in_use_estate)));
	upnp_uplink->set_choices(got.links);
	iptv.uplink->set_choices(got.links);
	relay.uplink->set_choices(got.links);
	if (got.lans != upnp_lan_words) {
		auto *made = new ncfg_word_checks(got.lans, QStringLiteral("global_upnp_lan"), this);

		made->setToolTip(upnp_lan->toolTip());
		upnp_lan_row->replaceWidget(upnp_lan, made);
		delete upnp_lan;
		upnp_lan = made;

		auto *networks = new ncfg_word_checks(got.lans, QStringLiteral("global_mdns"), this);

		networks->setToolTip(mdns_between->toolTip());
		mdns_row->replaceWidget(mdns_between, networks);
		delete mdns_between;
		mdns_between = networks;

		remake_between(&iptv, got.lans);
		remake_between(&relay, got.lans);
		upnp_lan_words = got.lans;
	}
	mdns_between->set_chosen(globals.mdns_between);
	iptv.uplink->setText(globals.iptv_uplink);
	iptv.lan->set_chosen(globals.iptv_lan);
	relay.uplink->setText(globals.ipv6_relay_uplink);
	relay.lan->set_chosen(globals.ipv6_relay_lan);
	upnp_on = !globals.upnp_uplink.isEmpty();
	upnp_button->setText(upnp_on ? QStringLiteral("turn UPnP off")
	                             : QStringLiteral("turn UPnP on"));
	upnp_uplink->setText(globals.upnp_uplink);
	upnp_lan->set_chosen(globals.upnp_lan.split(QRegularExpression(QStringLiteral("[,\\s]+")),
	    Qt::SkipEmptyParts));
	upnp_uplink->setEnabled(!upnp_on);
	upnp_lan->setEnabled(!upnp_on);

	/* Named rather than numbered, so a row means the same thing after
	 * somebody adds one above it. */
	const QPair<QString, QString> rows[] = {
		{ QStringLiteral("networking"), globals.networking },
		{ QStringLiteral("profile"),
		    globals.profile.isEmpty() ? QStringLiteral("none chosen") : globals.profile },
		/* In the radio buttons' words: the document's `none` and `from_dhcp`
		 * came to the table as they are spelt in the file. */
		{ QStringLiteral("hostname"),
		    globals.hostname.isEmpty() || globals.hostname == QLatin1String("none")
		        ? tr("left alone")
		        : globals.hostname == QLatin1String("from_dhcp") ? tr("from DHCP")
		                                                         : globals.hostname },
		{ QStringLiteral("country"),
		    globals.regdom.isEmpty() ? QStringLiteral("follows the machine")
		                             : QStringLiteral("%1, pinned").arg(globals.regdom) },
		{ QStringLiteral("UPnP and NAT-PMP"),
		    upnp_on ? QStringLiteral("on: mapped on %1, for %2")
		                  .arg(globals.upnp_uplink, globals.upnp_lan)
		            : QStringLiteral("off") },
		{ tr("found across networks"),
		    globals.mdns_between.isEmpty() ? tr("nothing")
		                                   : tr("between %1").arg(globals.mdns_between.join(
		                                         QStringLiteral(", "))) },
		{ tr("television from the provider"),
		    globals.iptv_uplink.isEmpty() ? tr("not carried")
		                                  : tr("from %1 to %2").arg(globals.iptv_uplink,
		                                        globals.iptv_lan.join(QStringLiteral(", "))) },
		{ tr("IPv6 network shared"),
		    globals.ipv6_relay_uplink.isEmpty() ? tr("none")
		                                        : tr("%1's, with %2").arg(globals.ipv6_relay_uplink,
		                                              globals.ipv6_relay_lan.join(QStringLiteral(", "))) },
		{ QStringLiteral("flow offload"),
		    globals.flow_offload.isEmpty() ? QStringLiteral("off") : globals.flow_offload },
		{ QStringLiteral("on drift"), globals.on_drift },
		{ QStringLiteral("locked"),
		    globals.locked.isEmpty() ? QStringLiteral("nothing")
		                             : globals.locked.join(QStringLiteral(", ")) },
		{ QStringLiteral("connected when"),
		    tr("%1, not counting %2")
		        .arg(connected_by(globals.connectivity_requires),
		            globals.connectivity_ignore.isEmpty()
		                ? QStringLiteral("the built-in list")
		                : globals.connectivity_ignore.join(QStringLiteral(", "))) },
		{ QStringLiteral("confirm window"),
		    globals.confirm ? ncfg_counted(globals.confirm, "second", "seconds")
		                    : QStringLiteral("none") },
		{ QStringLiteral("view"), globals.control_view },
		{ QStringLiteral("laptop"), globals.control_laptop },
		{ QStringLiteral("admin"), globals.control_root },
		{ QStringLiteral("view, remotely"),
		    globals.remote_view ? QStringLiteral("yes") : QStringLiteral("no") },
		{ QStringLiteral("laptop, remotely"),
		    globals.remote_laptop ? QStringLiteral("yes") : QStringLiteral("no") },
		{ QStringLiteral("admin, remotely"),
		    globals.remote_root ? QStringLiteral("yes") : QStringLiteral("no") },
		/* 10.1047: visitors, whom the estate's tiers above do not reach. */
		{ QStringLiteral("visitors from outside the estate"),
		    globals.remote_visitors.isEmpty() ? QStringLiteral("none")
		                                      : globals.remote_visitors },
	};
	constexpr int row_count = static_cast<int>(sizeof(rows) / sizeof(rows[0]));

	/* The ports UPnP has opened, read with the rest: see refresh(). */
	const QList<ncfg_mapping_row> &mapped = got.mapped;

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
	    "`view`, `laptop` and `admin` are who may ask this machine to do what, and "
	    "each includes the ones before it; the Access tab grants them user by user. "
	    "`admin` is root: whoever may change the "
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
	    ncfg_box(QMessageBox::Question, this, QStringLiteral("netcfgd"), what,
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
		ncfg_box(QMessageBox::Warning, this, QStringLiteral("netcfgd"), error);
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
		    upnp_lan->chosen().isEmpty()) {
			emit reported(QStringLiteral("UPnP needs the uplink it maps on and at least one "
			                             "LAN interface"));
			return;
		}
		const QMessageBox::StandardButton answer = ncfg_box(QMessageBox::Question, this,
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
	for (const QString &part : upnp_lan->chosen()) {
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

void ncfg_global_view::set_mdns()
{
	const QStringList chosen = mdns_between->chosen();

	if (chosen.size() == 1) {
		emit reported(tr("tick two networks or more, or none to carry nothing"));
		return;
	}
	/* The names are links' and interface blocks', which hold no quote. */
	write_choice(mdns_drop_in, mdns_ours, "mdns_between",
	    chosen.isEmpty() ? QString()
	                     : QStringLiteral("[\"%1\"]").arg(chosen.join(QStringLiteral("\", \""))),
	    chosen.isEmpty() ? tr("nothing is found across networks")
	                     : tr("found across %1").arg(chosen.join(QStringLiteral(", "))));
}

void ncfg_global_view::add_between(QBoxLayout *layout, between_row *is, const QString &name,
    const QString &words, const QString &off, const QString &uplink_tip, const QString &button,
    const QString &to, const QString &lan_tip)
{
	auto *head = new qtkit_flow_layout(nullptr, 0);
	auto *head_words = new QLabel(words, this);

	is->name = name;
	head->addWidget(head_words);
	is->uplink = new qtkit_choice_edit(QStringList(), this);
	is->uplink->setObjectName(QStringLiteral("global_%1_uplink").arg(name));
	is->uplink->setPlaceholderText(off);
	ncfg_wide_enough(is->uplink->lineEdit());
	is->uplink->setMinimumWidth(is->uplink->lineEdit()->minimumWidth() +
	                            is->uplink->style()->pixelMetric(QStyle::PM_ScrollBarExtent) + 8);
	is->uplink->setToolTip(uplink_tip);
	head_words->setBuddy(is->uplink);
	head->addWidget(is->uplink);
	is->button = new QPushButton(button, this);
	is->button->setObjectName(QStringLiteral("global_set_%1").arg(name));
	head->addWidget(is->button);
	layout->addLayout(head);
	is->row = new QHBoxLayout;
	auto *to_words = new QLabel(to, this);
	to_words->setAlignment(Qt::AlignLeft | Qt::AlignTop);
	is->row->addWidget(to_words, 0, Qt::AlignTop);
	is->lan = new ncfg_word_checks(QStringList(), QStringLiteral("global_%1").arg(name), this);
	is->lan->setToolTip(lan_tip);
	is->row->addWidget(is->lan, 1);
	layout->addLayout(is->row);
}

void ncfg_global_view::remake_between(between_row *is, const QStringList &links)
{
	auto *made = new ncfg_word_checks(links, QStringLiteral("global_%1").arg(is->name), this);

	made->setToolTip(is->lan->toolTip());
	is->row->replaceWidget(is->lan, made);
	delete is->lan;
	is->lan = made;
}

void ncfg_global_view::write_between(const between_row &is, const char *file, const QString &no_uplink,
    const QString &no_lan, const QString &said_off, const QString &said)
{
	const QString     uplink = is.uplink->text().trimmed();
	const QStringList chosen = is.lan->chosen();

	if (uplink.isEmpty() != chosen.isEmpty()) {
		emit reported(uplink.isEmpty() ? no_uplink : no_lan);
		return;
	}
	if (uplink.contains(QLatin1Char('"')) || uplink.contains(QLatin1Char('\\'))) {
		emit reported(tr("a link's name holds no quote"));
		return;
	}
	write_choice(file, is.ours, is.name.toLatin1().constData(),
	    uplink.isEmpty() ? QString()
	                     : QStringLiteral("{\n\t\tuplink = \"%1\"\n\t\tlan = [\"%2\"]\n\t}")
	                           .arg(uplink, chosen.join(QStringLiteral("\", \""))),
	    uplink.isEmpty() ? said_off : said.arg(uplink, chosen.join(QStringLiteral(", "))));
}

void ncfg_global_view::set_iptv()
{
	write_between(iptv, iptv_drop_in,
	    tr("say which link the provider sends television by, or tick no network"),
	    tr("tick the networks with a box, or say no link to carry nothing"), tr("no television is carried"),
	    tr("television from %1 to %2"));
}

void ncfg_global_view::set_ipv6_relay()
{
	write_between(relay, relay_drop_in,
	    tr("say which link's IPv6 network is shared, or tick no network"),
	    tr("tick the networks to share it with, or say no link to share nothing"),
	    tr("no IPv6 network is shared"), tr("the IPv6 network of %1 is shared with %2"));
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
	    QStringLiteral("global {\n\t%1 %2%3\n}\n")
	        .arg(QString::fromLatin1(key),
	            value.startsWith(QLatin1Char('{')) ? QString() : QStringLiteral("= "), value);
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
	const QString name = hostname_dhcp->isChecked()     ? QStringLiteral("dhcp")
	                     : hostname_static->isChecked() ? hostname->text().trimmed()
	                                                    : QString();

	if (hostname_static->isChecked() && name.isEmpty()) {
		emit reported(QStringLiteral("a named hostname needs the name"));
		return;
	}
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

void ncfg_global_view::set_locked()
{
	static const QRegularExpression unsafe(QStringLiteral("[\"\\\\\\n]"));
	const QStringList words =
	    locked->text().split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
	QStringList       quoted;

	for (const QString &word : words) {
		if (word.contains(unsafe)) {
			emit reported(QStringLiteral("a lock cannot carry a quote or a backslash"));
			return;
		}
		quoted << QStringLiteral("\"%1\"").arg(word);
	}
	/* Nothing is the file's absence, as every choice here is. */
	write_choice(locked_drop_in, locked_ours, "locked",
	    quoted.isEmpty() ? QString() : QStringLiteral("[%1]").arg(quoted.join(", ")),
	    quoted.isEmpty() ? QStringLiteral("nothing locked from here")
	                     : QStringLiteral("locked %1").arg(words.join(", ")));
}

void ncfg_global_view::set_connectivity()
{
	static const QRegularExpression unsafe(QStringLiteral("[\"\\\\\\n]"));
	const QString     requires_word = connectivity_requires->currentData().toString();
	const QStringList ignored = connectivity_ignore->text().split(
	    QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
	QStringList       body;
	QStringList       quoted;
	QString           error;

	for (const QString &name : ignored) {
		if (name.contains(unsafe)) {
			emit reported(QStringLiteral("an interface name cannot carry a quote or a "
			                             "backslash"));
			return;
		}
		quoted << QStringLiteral("\"%1\"").arg(name);
	}
	/* Each key only where chosen: the rest follows the build. */
	if (!requires_word.isEmpty()) {
		body << QStringLiteral("\t\trequires = \"%1\"").arg(requires_word);
	}
	if (!quoted.isEmpty()) {
		body << QStringLiteral("\t\tignore = [%1]").arg(quoted.join(", "));
	}
	if (body.isEmpty()) {
		if (!connectivity_ours) {
			emit reported(QStringLiteral("connectivity is not chosen from here; another file "
			                             "chooses it, or it already follows the default"));
			return;
		}
		if (!connection->config_delete(QString::fromLatin1(connectivity_drop_in), &error)) {
			emit reported(error);
			return;
		}
		emit reported(QStringLiteral("removed %1: connectivity follows the default.")
		        .arg(QString::fromLatin1(connectivity_drop_in)));
		emit changed();
		refresh();
		return;
	}
	const QString text = QStringLiteral("global {\n\tconnectivity {\n%1\n\t}\n}\n")
	                         .arg(body.join(QLatin1Char('\n')));
	if (!connection->config_put(QString::fromLatin1(connectivity_drop_in), text, true, &error)) {
		note->setText(error);
		emit reported(error);
		return;
	}
	emit reported(QStringLiteral("wrote %1. netcfgd puts it in effect itself; Apply... shows "
	                             "anything it holds back.")
	        .arg(QString::fromLatin1(connectivity_drop_in)));
	emit changed();
	refresh();
}

void ncfg_global_view::set_in_use()
{
	const QList<QPair<QComboBox *, const char *>> keys {
		{ in_use_nfs, "nfs" }, { in_use_ssh, "ssh" }, { in_use_estate, "estate" }
	};
	QStringList body;
	QString     error;

	/* Each key only where chosen: the rest follows the build. */
	for (const auto &key : keys) {
		const int chosen = key.first->currentData().toInt();

		if (chosen >= 0) {
			body << QStringLiteral("\t\t%1 = %2")
			            .arg(QString::fromLatin1(key.second),
			                chosen ? QStringLiteral("true") : QStringLiteral("false"));
		}
	}
	if (body.isEmpty()) {
		if (!in_use_ours) {
			emit reported(QStringLiteral("what keeps a link is not chosen from here; another "
			                             "file chooses it, or it already follows the default"));
			return;
		}
		if (!connection->config_delete(QString::fromLatin1(in_use_drop_in), &error)) {
			emit reported(error);
			return;
		}
		emit reported(QStringLiteral("removed %1: what keeps a link follows the default.")
		        .arg(QString::fromLatin1(in_use_drop_in)));
		emit changed();
		refresh();
		return;
	}
	const QString text = QStringLiteral("global {\n\tin_use {\n%1\n\t}\n}\n")
	                         .arg(body.join(QLatin1Char('\n')));
	if (!connection->config_put(QString::fromLatin1(in_use_drop_in), text, true, &error)) {
		note->setText(error);
		emit reported(error);
		return;
	}
	emit reported(QStringLiteral("wrote %1. netcfgd puts it in effect itself.")
	        .arg(QString::fromLatin1(in_use_drop_in)));
	emit changed();
	refresh();
}
