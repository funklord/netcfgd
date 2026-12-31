/*
 * access_point_dialog.cpp -- the editor described in access_point_dialog.h.
 */
#include "access_point_dialog.h"
#include "choice_edit.h"
#include "fixed_name.h"
#include "in_window.h"

#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QTableWidget>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

namespace {

struct choice {
	const char *shown;
	const char *key;
};

/* How stations authenticate to it.
 *
 * Narrower than a station profile's list, and deliberately: `eap` on an access
 * point means pointing hostapd at a RADIUS server rather than holding a
 * credential, which is a different form and not this one. The model's type is
 * shared and wide; what this offers is what netcfgd can render. */
const choice securities[] = {
	{ "WPA2/WPA3 passphrase", "psk" },
	{ "open -- no passphrase", "open" },
	{ "OWE -- opportunistic encryption", "owe" },
	/* WPA2/WPA3-Enterprise (10.947, 10.952): each person logs in, and the
	 * RADIUS server named below checks them. */
	{ "each person logs in -- a RADIUS server checks them", "radius" },
	/* 10.954: the estate's own logins, checked by the FreeRADIUS netcfgd
	 * runs beside hostapd -- `ncfg login add` makes them. */
	{ "each person logs in -- with this estate's logins", "login" },
};

/* Absent offers both, as for a network: pinning a generation is the
 * exception. */
const choice protos[] = {
	{ "WPA2 and WPA3", "" },
	{ "WPA2 only", "wpa2" },
	{ "WPA3 only", "wpa3" },
};

const choice bands[] = {
	{ "let hostapd choose", "" },
	{ "2.4 GHz", "2.4" },
	{ "5 GHz", "5" },
	{ "6 GHz -- WPA3, and a country", "6" },
};

/* How wide the radio runs (10.597-10.599, 10.959). The first is the channel's
 * own width, which is what writing nothing means; 80 and 160 do not exist on
 * 2.4 GHz, and the compiler says so. */
const choice widths[] = {
	{ "as the channel allows", "" },
	{ "20 MHz", "20" },
	{ "40 MHz", "40" },
	{ "80 MHz -- 5 and 6 GHz", "80" },
	{ "160 MHz -- 6 GHz, or 5 GHz by radar channels", "160" },
};

/* Who may associate. One list or the other, never both, because hostapd reads
 * one file or the other. */
const choice acls[] = {
	{ "everyone", "" },
	{ "only these stations", "allow" },
	{ "everyone but these", "deny" },
};

void fill(QComboBox *box, const choice *from, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		box->addItem(QString::fromLatin1(from[i].shown), QString::fromLatin1(from[i].key));
	}
}

void select(QComboBox *box, const QString &key)
{
	const int at = box->findData(key);
	if (at >= 0) {
		box->setCurrentIndex(at);
	}
}

bool safe_value(const QString &text)
{
	return !text.contains(QLatin1Char('"')) && !text.contains(QLatin1Char('\\')) &&
	       !text.contains(QLatin1Char('\n'));
}

} // namespace

QString ncfg_access_point_block(const ncfg_access_point_config &settings)
{
	QStringList body;

	body << QStringLiteral("\tdevice = \"%1\"").arg(settings.device);
	if (settings.channel > 0) {
		body << QStringLiteral("\tchannel = %1").arg(settings.channel);
	}
	if (!settings.band.isEmpty()) {
		body << QStringLiteral("\tband = \"%1\"").arg(settings.band);
	}
	if (!settings.regdom.isEmpty()) {
		body << QStringLiteral("\tregdom = \"%1\"").arg(settings.regdom);
	}
	/* Only when true. `hidden = false` is what an access point does unless
	 * somebody says otherwise, and it is not a security measure either way --
	 * it suppresses the name in beacons and makes every client that knows the
	 * network broadcast it while probing, wherever they are. */
	if (settings.hidden) {
		body << QStringLiteral("\thidden = true");
	}
	if (settings.isolate_stations) {
		body << QStringLiteral("\tisolate_stations = true");
	}
	if (settings.join_button) {
		body << QStringLiteral("\tjoin_button = true");
	}

	/* The `wifi` block, which is the same shape a station profile's is: the
	 * compiler parses both with one reader. A passphrase is a reference and
	 * never the passphrase, which is what makes a document safe to write to
	 * /run. */
	body << QStringLiteral("\twifi {");
	if (settings.security == QLatin1String("psk")) {
		body << QStringLiteral("\t\tpsk = \"%1\"").arg(settings.credential);
		if (!settings.proto.isEmpty()) {
			body << QStringLiteral("\t\tproto = \"%1\"").arg(settings.proto);
		}
	} else if (settings.security == QLatin1String("owe")) {
		body << QStringLiteral("\t\towe = true");
	} else if (settings.security == QLatin1String("open")) {
		body << QStringLiteral("\t\topen = true");
	} else if (settings.security == QLatin1String("radius")) {
		/* 10.952: the server, its port where it is not 1812, the secret's
		 * reference, and each VLAN `ID=BRIDGE` as a block of its own. */
		body << QStringLiteral("\t\tradius {");
		body << QStringLiteral("\t\t\tserver = \"%1\"").arg(settings.radius_server);
		if (settings.radius_port > 0) {
			body << QStringLiteral("\t\t\tport = %1").arg(settings.radius_port);
		}
		body << QStringLiteral("\t\t\tsecret = \"%1\"").arg(settings.credential);
		const QStringList vlans =
		    settings.radius_vlans.split(QLatin1Char(' '), Qt::SkipEmptyParts);
		for (const QString &one : vlans) {
			const QString id = one.section(QLatin1Char('='), 0, 0);
			const QString bridge = one.section(QLatin1Char('='), 1);
			body << QStringLiteral("\t\t\tvlan \"%1\" { bridge = \"%2\" }").arg(id, bridge);
		}
		body << QStringLiteral("\t\t}");
	} else if (settings.security == QLatin1String("login")) {
		/* 10.954: the certificate's reference and the same VLANs. */
		body << QStringLiteral("\t\tlogin {");
		body << QStringLiteral("\t\t\tcertificate = \"%1\"").arg(settings.credential);
		if (!settings.client_ca.isEmpty()) {
			body << QStringLiteral("\t\t\tclient_ca = \"%1\"").arg(settings.client_ca);
		}
		const QStringList vlans =
		    settings.radius_vlans.split(QLatin1Char(' '), Qt::SkipEmptyParts);
		for (const QString &one : vlans) {
			const QString id = one.section(QLatin1Char('='), 0, 0);
			const QString bridge = one.section(QLatin1Char('='), 1);
			body << QStringLiteral("\t\t\tvlan \"%1\" { bridge = \"%2\" }").arg(id, bridge);
		}
		body << QStringLiteral("\t\t}");
	}
	/* Anything else -- a kind a later netcfgd adds --
	 * writes no security at all, so the compiler refuses the block as one
	 * naming none. Falling through to `open = true` would turn a network
	 * this dialog cannot describe into one anybody may join. */
	body << QStringLiteral("\t}");

	if (!settings.acl_policy.isEmpty()) {
		QStringList quoted;
		const QStringList each =
		    settings.stations.split(QLatin1Char(' '), Qt::SkipEmptyParts);
		for (const QString &one : each) {
			quoted << QStringLiteral("\"%1\"").arg(one);
		}
		body << QStringLiteral("\taccess_control {");
		body << QStringLiteral("\t\t%1 = [%2]")
		        .arg(settings.acl_policy, quoted.join(QStringLiteral(", ")));
		body << QStringLiteral("\t}");
	}

	/* Each only where it says something: the language's defaults are these
	 * keys absent, and a block that stated them would read as a choice. */
	if (settings.width > 0) {
		body << QStringLiteral("\twidth = %1").arg(settings.width);
	}
	if (settings.neighbour_reports) {
		body << QStringLiteral("\tneighbour_reports = true");
	}
	if (settings.steering) {
		QStringList steer;
		if (settings.steering_signal < 0) {
			steer << QStringLiteral("signal = %1").arg(settings.steering_signal);
		}
		if (settings.steering_band) {
			steer << QStringLiteral("band = true");
		}
		body << QStringLiteral("\tsteering { %1 }").arg(steer.join(QStringLiteral("; ")));
	}
	if (settings.wds) {
		body << QStringLiteral("\twds = true");
	}
	if (settings.fast_roaming) {
		body << QStringLiteral("\tfast_roaming = true");
	}
	if (!settings.mobility_domain.isEmpty()) {
		body << QStringLiteral("\tmobility_domain = \"%1\"").arg(settings.mobility_domain);
	}
	if (!settings.roaming_key.isEmpty()) {
		body << QStringLiteral("\troaming_key = \"%1\"").arg(settings.roaming_key);
	}
	/* Its own passwords (10.935), each a reference and, where set, a zone. */
	for (const QStringList &one : settings.keys) {
		if (one.value(0).isEmpty()) {
			continue;
		}
		QString line = QStringLiteral("\tkey \"%1\" { passphrase = \"%2\"")
		                   .arg(one.value(0), one.value(1));
		if (!one.value(2).isEmpty()) {
			line += QStringLiteral("; zone = \"%1\"").arg(one.value(2));
		}
		body << line + QStringLiteral(" }");
	}
	for (const auto &one : settings.neighbours) {
		body << (one.second > 0
		    ? QStringLiteral("\tneighbour \"%1\" { channel = %2 }").arg(one.first).arg(one.second)
		    : QStringLiteral("\tneighbour \"%1\" { }").arg(one.first));
	}

	QStringList block;
	block << QStringLiteral("# Written by netcfgd's gui. Ordinary netcfgd configuration:");
	block << QStringLiteral("# edit it, diff it, commit it, or delete it.");
	block << QString();
	block << QStringLiteral("access_point \"%1\" {").arg(settings.id);
	block << body;
	block << QStringLiteral("}");
	return block.join(QStringLiteral("\n")) + QStringLiteral("\n");
}

ncfg_access_point_dialog::ncfg_access_point_dialog(ncfg_connection *connection,
    const ncfg_access_point_config &existing, QWidget *parent)
    : QDialog(parent), connection(connection), before(existing), editing(!existing.id.isEmpty())
{
	setWindowTitle(editing ? QStringLiteral("access point: %1").arg(existing.id)
	                       : QStringLiteral("new access point"));
	setObjectName(QStringLiteral("access_point_dialog"));

	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();
	form_layout = form;

	id = new QLineEdit(existing.id, this);
	id->setObjectName(QStringLiteral("ap_id"));
	/* The id is the SSID as written and the block's name and the drop-in's
	 * filename, which is why it is fixed once there is something to edit:
	 * changing it would write a second access point and leave the first. */
	ncfg_fix_name(id, editing, QStringLiteral("access point"));
	id->setPlaceholderText(QStringLiteral("the network name to broadcast"));
	form->addRow(QStringLiteral("name"), id);

	/* Typed is typed, or chosen from the radios there are (qtkit_choice_edit). */
	device = new qtkit_choice_edit({}, this);
	device->setObjectName(QStringLiteral("ap_device"));
	form->addRow(QStringLiteral("radio"), device);

	security = new qtkit_combo_box(this);
	security->setObjectName(QStringLiteral("ap_security"));
	fill(security, securities, sizeof(securities) / sizeof(securities[0]));
	form->addRow(QStringLiteral("security"), security);

	credential = new QLineEdit(this);
	credential->setObjectName(QStringLiteral("ap_credential"));
	/* **A passphrase or a reference** (10.782). It took only `@secret:NAME`,
	 * with `ncfg secret set` to put the passphrase there, so an access point
	 * with a passphrase could not be made from this window at all -- while the
	 * network dialog beside it stores one through `secret_put`. Typed, it is
	 * stored the same way and the block gets the reference; it is hidden as it
	 * is typed, and a reference, which is no secret, is shown. */
	credential->setPlaceholderText(QStringLiteral("8 to 63 characters, or @secret:NAME"));
	connect(credential, &QLineEdit::textChanged, this, [this](const QString &text) {
		credential->setEchoMode(text.startsWith(QLatin1Char('@')) || text.isEmpty()
		                            ? QLineEdit::Normal
		                            : QLineEdit::Password);
	});
	form->addRow(QStringLiteral("passphrase"), credential);

	/* The RADIUS server, by address since hostapd takes no name, and the
	 * VLANs it may put a person in, each to a bridge (10.950, 10.952). */
	radius_server = new QLineEdit(this);
	radius_server->setObjectName(QStringLiteral("ap_radius_server"));
	radius_server->setPlaceholderText(QStringLiteral("192.0.2.5"));
	form->addRow(QStringLiteral("RADIUS server"), radius_server);
	radius_port = new QSpinBox(this);
	radius_port->setObjectName(QStringLiteral("ap_radius_port"));
	radius_port->setRange(0, 65535);
	radius_port->setSpecialValueText(QStringLiteral("1812, the default"));
	form->addRow(QStringLiteral("RADIUS port"), radius_port);
	radius_vlans = new QLineEdit(this);
	radius_vlans->setObjectName(QStringLiteral("ap_radius_vlans"));
	radius_vlans->setPlaceholderText(QStringLiteral("10=br-staff 20=br-guest"));
	radius_vlans->setToolTip(QStringLiteral(
	    "The VLANs the server may put a person in, each with the bridge their device "
	    "joins: its address and zone are that bridge's. Leave empty to keep everybody "
	    "on this radio's network."));
	form->addRow(QStringLiteral("VLANs"), radius_vlans);

	/* One of the stored secrets offered (choice_edit.h). */
	const QStringList stored = connection ? connection->stored_secret_references()
	                                      : QStringList();
	client_ca = new qtkit_choice_edit(stored, this);
	client_ca->setObjectName(QStringLiteral("ap_client_ca"));
	client_ca->setPlaceholderText(
	    QStringLiteral("empty: by password only, or @secret:NAME of the CA that signs them"));
	client_ca->setToolTip(QStringLiteral(
	    "Who signs the certificates people's devices log in with. `ncfg login certificate add` "
	    "says whose each one is."));
	form->addRow(QStringLiteral("devices' certificates"), client_ca);

	proto = new qtkit_combo_box(this);
	proto->setObjectName(QStringLiteral("ap_proto"));
	fill(proto, protos, sizeof(protos) / sizeof(protos[0]));
	form->addRow(QStringLiteral("generation"), proto);

	band = new qtkit_combo_box(this);
	band->setObjectName(QStringLiteral("ap_band"));
	fill(band, bands, sizeof(bands) / sizeof(bands[0]));
	form->addRow(QStringLiteral("band"), band);

	channel = new QSpinBox(this);
	channel->setObjectName(QStringLiteral("ap_channel"));
	channel->setRange(0, 233);
	channel->setSpecialValueText(QStringLiteral("hostapd chooses"));
	form->addRow(QStringLiteral("channel"), channel);

	regdom = ncfg_country_choice(this);
	regdom->setObjectName(QStringLiteral("ap_regdom"));
	regdom->setPlaceholderText(QStringLiteral("SE -- the country it is in"));
	form->addRow(QStringLiteral("regulatory domain"), regdom);

	hidden = new qtkit_wrapping_check(QStringLiteral("do not broadcast the name"), this);
	hidden->setObjectName(QStringLiteral("ap_hidden"));
	hidden->setToolTip(QStringLiteral(
	    "Not a security measure. It keeps the network out of a list of nearby ones "
	    "and makes every client that knows it broadcast the name while probing, "
	    "wherever they are."));
	form->addRow(QString(), hidden);

	isolate_stations = new qtkit_wrapping_check(QStringLiteral("keep its stations from reaching each other"),
	    this);
	isolate_stations->setObjectName(QStringLiteral("ap_isolate_stations"));
	isolate_stations->setToolTip(QStringLiteral(
	    "For a guest network: a station on this access point cannot reach another on "
	    "it. Keeping guests off the rest of the network is the firewall's part."));
	form->addRow(QString(), isolate_stations);

	join_button = new qtkit_wrapping_check(tr("a device may join by its button"), this);
	join_button->setObjectName(QStringLiteral("ap_join_button"));
	join_button->setToolTip(tr(
	    "For a printer or a smart plug, which has no keyboard: \"join by a button...\" beside the "
	    "access points lets one in within two minutes. Needs a passphrase that WPA2 takes."));
	form->addRow(QString(), join_button);

	acl_policy = new qtkit_combo_box(this);
	acl_policy->setObjectName(QStringLiteral("ap_acl_policy"));
	fill(acl_policy, acls, sizeof(acls) / sizeof(acls[0]));
	form->addRow(QStringLiteral("who may associate"), acl_policy);

	stations = new QLineEdit(this);
	stations->setObjectName(QStringLiteral("ap_stations"));
	stations->setPlaceholderText(QStringLiteral("00:11:22:33:44:55 -- addresses, "
	            "separated by spaces"));
	form->addRow(QStringLiteral("stations"), stations);

	width = new qtkit_combo_box(this);
	width->setObjectName(QStringLiteral("ap_width"));
	fill(width, widths, sizeof(widths) / sizeof(widths[0]));
	form->addRow(QStringLiteral("width"), width);

	neighbour_reports = new qtkit_wrapping_check(QStringLiteral("tell stations about the other access "
	                    "points (802.11k)"), this);
	neighbour_reports->setObjectName(QStringLiteral("ap_neighbour_reports"));
	form->addRow(QString(), neighbour_reports);

	/* Steering, as its two triggers: a weak signal, and a station on 2.4 GHz
	 * that could be on 5. Neither on is no `steering` block at all. */
	steering_signal = new QSpinBox(this);
	steering_signal->setObjectName(QStringLiteral("ap_steering_signal"));
	steering_signal->setRange(-100, 0);
	steering_signal->setSuffix(QStringLiteral(" dBm"));
	steering_signal->setSpecialValueText(QStringLiteral("not by signal"));
	steering_signal->setValue(0);
	steering_signal->setToolTip(QStringLiteral(
	    "Ask a station heard weaker than this to move to another of this network's "
	    "access points. -75 is a station about to lose its link."));
	form->addRow(QStringLiteral("steer below"), steering_signal);

	steering_band = new qtkit_wrapping_check(QStringLiteral("steer 2.4 GHz stations to 5 GHz"), this);
	steering_band->setObjectName(QStringLiteral("ap_steering_band"));
	form->addRow(QString(), steering_band);

	wds = new qtkit_wrapping_check(QStringLiteral("let stations bridge through it (4-address)"), this);
	wds->setObjectName(QStringLiteral("ap_wds"));
	form->addRow(QString(), wds);

	/* 802.11r (10.593): every access point of one network shares the domain
	 * and the key, which is why the key is a reference to a stored secret. */
	fast_roaming = new qtkit_wrapping_check(QStringLiteral("fast roaming between this network's access "
	                           "points (802.11r)"), this);
	fast_roaming->setObjectName(QStringLiteral("ap_fast_roaming"));
	form->addRow(QString(), fast_roaming);
	/* Sixteen bits, shown in hexadecimal as hostapd writes it; the bottom of
	 * the range is "not written", which derives one from the network. */
	mobility_domain = new QSpinBox(this);
	mobility_domain->setObjectName(QStringLiteral("ap_mobility_domain"));
	mobility_domain->setRange(-1, 0xffff);
	mobility_domain->setDisplayIntegerBase(16);
	mobility_domain->setValue(-1);
	mobility_domain->setSpecialValueText(QStringLiteral("derived from the network"));
	mobility_domain->setToolTip(QStringLiteral("the same on every access point of this "
	                            "network, in hexadecimal"));
	form->addRow(QStringLiteral("mobility domain"), mobility_domain);
	roaming_key = new qtkit_choice_edit(stored, this);
	roaming_key->setObjectName(QStringLiteral("ap_roaming_key"));
	roaming_key->setPlaceholderText(QStringLiteral("@secret:NAME, the same on every access "
	                              "point"));
	form->addRow(QStringLiteral("roaming key"), roaming_key);

	neighbours = new QTableWidget(0, 2, this);
	neighbours->setObjectName(QStringLiteral("ap_neighbours"));
	neighbours->setHorizontalHeaderLabels({ QStringLiteral("bssid"), QStringLiteral("channel") });
	neighbours->verticalHeader()->setVisible(false);
	neighbours->horizontalHeader()->setStretchLastSection(true);
	neighbours->setMaximumHeight(100);
	neighbours->setToolTip(QStringLiteral("access points of this network that netcfgd does not "
	                     "run, told to stations in neighbour reports"));
	form->addRow(QStringLiteral("neighbours"), neighbours);
	{
		auto *row = new QHBoxLayout();
		auto *add = new QPushButton(QStringLiteral("add neighbour"), this);
		auto *drop = new QPushButton(QStringLiteral("remove neighbour"), this);
		row->addWidget(add);
		row->addWidget(drop);
		row->addStretch(1);
		form->addRow(QString(), row);
		connect(add, &QPushButton::clicked, this, [this]() {
			neighbours->insertRow(neighbours->rowCount());
			neighbours->setCurrentCell(neighbours->rowCount() - 1, 0);
		});
		connect(drop, &QPushButton::clicked, this, [this]() {
			if (neighbours->currentRow() >= 0) {
				neighbours->removeRow(neighbours->currentRow());
			}
		});
	}

	keys = new QTableWidget(0, 3, this);
	keys->setObjectName(QStringLiteral("ap_keys"));
	keys->setHorizontalHeaderLabels(
	    { QStringLiteral("name"), QStringLiteral("passphrase"), QStringLiteral("zone") });
	keys->verticalHeader()->setVisible(false);
	keys->horizontalHeader()->setStretchLastSection(true);
	keys->setMaximumHeight(100);
	keys->setToolTip(QStringLiteral("passwords of this network's own, each `@secret:NAME`; a "
	               "station that joins with one is put in its zone. WPA2 only"));
	keys->setAccessibleName(QStringLiteral("keys"));
	form->addRow(QStringLiteral("keys"), keys);
	{
		auto *row = new QHBoxLayout();
		auto *add = new QPushButton(QStringLiteral("add key"), this);
		auto *drop = new QPushButton(QStringLiteral("remove key"), this);
		row->addWidget(add);
		row->addWidget(drop);
		row->addStretch(1);
		form->addRow(QString(), row);
		connect(add, &QPushButton::clicked, this, [this]() {
			keys->insertRow(keys->rowCount());
			keys->setCurrentCell(keys->rowCount() - 1, 0);
		});
		connect(drop, &QPushButton::clicked, this, [this]() {
			if (keys->currentRow() >= 0) {
				keys->removeRow(keys->currentRow());
			}
		});
	}

	auto *holder = new QWidget(this);
	holder->setLayout(form);
	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(this);
	note->setObjectName(QStringLiteral("ap_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	save_button = buttons->addButton(QStringLiteral("Save"), QDialogButtonBox::AcceptRole);
	save_button->setObjectName(QStringLiteral("ap_save"));
	remove_button = nullptr;
	if (editing) {
		remove_button = buttons->addButton(QStringLiteral("delete"),
		    QDialogButtonBox::DestructiveRole);
		remove_button->setObjectName(QStringLiteral("ap_remove"));
		connect(remove_button, &QPushButton::clicked, this, &ncfg_access_point_dialog::remove);
	}
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save_button, &QPushButton::clicked, this, &ncfg_access_point_dialog::submit);
	connect(security, &QComboBox::currentIndexChanged, this,
	    &ncfg_access_point_dialog::security_changed);
	connect(neighbour_reports, &QCheckBox::toggled, this,
	    &ncfg_access_point_dialog::reports_changed);
	layout->addWidget(buttons);

	offer_radios();
	if (editing) {
		device->setCurrentText(existing.device);
		select(security, existing.security);
		/* Restored, as the network dialog's is: unrestored, the combo
		 * opened at "both" and a save widened a WPA3-only access point to
		 * take WPA2 again (10.631). */
		select(proto, existing.proto);
		/* As written, provider and all (10.628). */
		credential->setText(existing.credential);
		radius_server->setText(existing.radius_server);
		radius_port->setValue(existing.radius_port > 0 ? existing.radius_port : 0);
		radius_vlans->setText(existing.radius_vlans);
		client_ca->setText(existing.client_ca);
		select(band, existing.band);
		channel->setValue(existing.channel > 0 ? existing.channel : 0);
		regdom->setText(existing.regdom);
		hidden->setChecked(existing.hidden);
		isolate_stations->setChecked(existing.isolate_stations);
		join_button->setChecked(existing.join_button);
		select(acl_policy, existing.acl_policy);
		stations->setText(existing.stations);
		select(width, existing.width > 0 ? QString::number(existing.width) : QString());
		neighbour_reports->setChecked(existing.neighbour_reports);
		steering_signal->setValue(existing.steering ? existing.steering_signal : 0);
		steering_band->setChecked(existing.steering && existing.steering_band);
		wds->setChecked(existing.wds);
		fast_roaming->setChecked(existing.fast_roaming);
		bool hex = false;
		const int domain = existing.mobility_domain.toInt(&hex, 16);
		mobility_domain->setValue(hex && domain >= 0 && domain <= 0xffff ? domain : -1);
		roaming_key->setText(existing.roaming_key);
		for (const QStringList &one : existing.keys) {
			const int row = keys->rowCount();
			keys->insertRow(row);
			for (int column = 0; column < 3; column++) {
				keys->setItem(row, column, new QTableWidgetItem(one.value(column)));
			}
		}
		for (const auto &one : existing.neighbours) {
			const int row = neighbours->rowCount();
			neighbours->insertRow(row);
			neighbours->setItem(row, 0, new QTableWidgetItem(one.first));
			neighbours->setItem(row, 1, new QTableWidgetItem(
			    one.second > 0 ? QString::number(one.second) : QString()));
		}

		/* **What hostapd actually took**, where it differs from what the block
		 * asks for. A channel can be refused and a band unsupported, and
		 * hostapd then chooses -- an access point beaconing on channel 6 while
		 * the block says 36 is a fact only the observation has, and the one an
		 * operator is looking for when the network is not where they put it. */
		if (existing.running && existing.started_channel > 0
		    && existing.channel > 0 && existing.started_channel != existing.channel) {
			note->setText(QStringLiteral("running on channel %1, not %2: hostapd chose "
			              "when it could not take the one configured")
			          .arg(existing.started_channel)
			          .arg(existing.channel));
		}
	}
	security_changed();
	reports_changed();
	/* At the size of all of its form, once what it shows has been chosen
	 * (qtkit_form_area), where it opened at 560 by 600 whatever the form held:
	 * the whole dialog up to nine tenths of the screen, its buttons counted
	 * (10.1125). */
	resize(sizeHint());
}

void ncfg_access_point_dialog::reports_changed()
{
	steering_signal->setEnabled(neighbour_reports->isChecked());
	steering_band->setEnabled(neighbour_reports->isChecked());
}

void ncfg_access_point_dialog::offer_radios()
{
	QList<ncfg_link_row> links;
	QString error;
	if (!connection->links(&links, &error)) {
		note->setText(error);
		return;
	}
	QStringList radios;
	for (const ncfg_link_row &link : links) {
		if (link.wireless) {
			radios << link.name;
		}
	}
	device->set_choices(radios);
	/* Editable rather than a closed list: a radio that is not plugged in yet
	 * has no row, and an access point for one is a perfectly ordinary thing to
	 * write before the card arrives. */
	if (radios.isEmpty()) {
		note->setText(QStringLiteral("this machine reports no radio. An access point can "
		              "still be written for one that is not here yet."));
	}
}

void ncfg_access_point_dialog::security_changed()
{
	const QString kind = security->currentData().toString();
	const bool    radius = kind == QLatin1String("radius");
	const bool    login = kind == QLatin1String("login");
	/* A member: the form is inside a scroll area since 10.612. */
	QFormLayout *form = form_layout;
	if (form) {
		form->setRowVisible(credential, kind == QLatin1String("psk") || radius || login);
		form->setRowVisible(proto, kind == QLatin1String("psk"));
		form->setRowVisible(radius_server, radius);
		form->setRowVisible(radius_port, radius);
		form->setRowVisible(radius_vlans, radius || login);
		form->setRowVisible(client_ca, login);
		/* One field, three secrets: a RADIUS server knows this access point
		 * by a secret of its own, which is not a passphrase anybody types
		 * to join, and a login's is the certificate FreeRADIUS shows. */
		if (QLabel *label = qobject_cast<QLabel *>(form->labelForField(credential))) {
			label->setText(radius ? QStringLiteral("RADIUS secret")
			               : login ? QStringLiteral("certificate")
			                       : QStringLiteral("passphrase"));
		}
		credential->setPlaceholderText(radius
		    ? QStringLiteral("the secret the server knows this access point by, or @secret:NAME")
		    : login
		    ? QStringLiteral("@secret:NAME -- its key and certificate chain in one PEM, stored "
		                     "with `ncfg secret set NAME`")
		    : QStringLiteral("8 to 63 characters, or @secret:NAME"));
	}
}

QString ncfg_access_point_dialog::block_text() const
{
	ncfg_access_point_config settings;
	settings.id = id->text().trimmed();
	settings.device = device->currentText().trimmed();
	settings.security = security->currentData().toString();
	settings.credential = credential->text().trimmed();
	settings.radius_server = radius_server->text().trimmed();
	settings.radius_port = radius_port->value() > 0 ? radius_port->value() : -1;
	settings.radius_vlans = radius_vlans->text().simplified();
	settings.client_ca = client_ca->text().trimmed();
	settings.proto = settings.security == QLatin1String("psk")
	    ? proto->currentData().toString() : QString();
	settings.band = band->currentData().toString();
	settings.channel = channel->value();
	settings.regdom = regdom->text().trimmed();
	settings.hidden = hidden->isChecked();
	settings.isolate_stations = isolate_stations->isChecked();
	settings.join_button = join_button->isChecked();
	settings.acl_policy = acl_policy->currentData().toString();
	settings.stations = stations->text().trimmed();
	settings.width = width->currentData().toString().isEmpty()
	    ? -1
	    : width->currentData().toString().toInt();
	settings.neighbour_reports = neighbour_reports->isChecked();
	/* Disabled controls say nothing: steering without reports is refused,
	 * so unticking reports drops the steering with them. */
	settings.steering_signal = settings.neighbour_reports ? steering_signal->value() : 0;
	settings.steering_band = settings.neighbour_reports && steering_band->isChecked();
	settings.steering = settings.steering_signal < 0 || settings.steering_band;
	settings.wds = wds->isChecked();
	settings.fast_roaming = fast_roaming->isChecked();
	settings.mobility_domain = mobility_domain->value() < 0
	                           ? QString()
	                           : QStringLiteral("%1").arg(mobility_domain->value(), 4, 16,
	                                 QLatin1Char('0'));
	settings.roaming_key = roaming_key->text().trimmed();
	for (int row = 0; row < keys->rowCount(); row++) {
		QStringList one;
		for (int column = 0; column < 3; column++) {
			const QTableWidgetItem *cell = keys->item(row, column);
			one << (cell ? cell->text().trimmed() : QString());
		}
		settings.keys << one;
	}
	for (int row = 0; row < neighbours->rowCount(); row++) {
		const QTableWidgetItem *bssid = neighbours->item(row, 0);
		const QTableWidgetItem *channel = neighbours->item(row, 1);
		settings.neighbours << qMakePair(bssid ? bssid->text().trimmed() : QString(),
		                           channel && !channel->text().trimmed().isEmpty()
		                               ? channel->text().trimmed().toInt() : -1);
	}
	return ncfg_access_point_block(settings);
}

bool ncfg_access_point_dialog::save(QString *error)
{
	submit();
	if (summary.isEmpty()) {
		*error = note->text();
	}
	return !summary.isEmpty();
}

void ncfg_access_point_dialog::submit()
{
	/* Refused rather than approximated, as the network and interface dialogs
	 * are (10.606): width, steering, fast roaming and the rest have no field
	 * here, and the block is written whole. */
	if (editing && !before.unmodelled.isEmpty()) {
		note->setText(QStringLiteral(
		    "this access point's configuration carries %1, which this dialog has no "
		    "field for -- saving would delete it. Edit the file instead: "
		    "`ncfg config edit access-point-%2`.")
		        .arg(before.unmodelled, before.id));
		return;
	}
	/* The passphrase is not one of these: it never reaches the block, and a
	 * quote is a fine character in one. A reference is, and is checked. */
	const bool typed = !credential->text().trimmed().startsWith(QLatin1Char('@'));
	const QLineEdit *values[] = { id, typed ? id : credential, stations, radius_server,
		                      radius_vlans };
	QStringList texts = { roaming_key->text(), client_ca->text(), regdom->text() };
	for (const QLineEdit *value : values) {
		texts << value->text();
	}
	for (const QString &text : texts) {
		if (!safe_value(text)) {
			note->setText(QStringLiteral("a value cannot carry a quote, a backslash "
			              "or a newline"));
			return;
		}
	}
	/* A neighbour's cells are text in the block: its BSSID one word with
	 * nothing that could close the line, its channel a number (10.612). */
	for (int row = 0; row < neighbours->rowCount(); row++) {
		const QString bssid = neighbours->item(row, 0) ? neighbours->item(row, 0)->text().trimmed()
		                                               : QString();
		const QString channel = neighbours->item(row, 1)
		    ? neighbours->item(row, 1)->text().trimmed() : QString();
		bool number = true;
		if (!channel.isEmpty()) {
			const int value = channel.toInt(&number);
			number = number && value >= 1 && value <= 233;
		}
		if (bssid.isEmpty() || !safe_value(bssid) || bssid.contains(QLatin1Char(' ')) ||
		    bssid.contains(QLatin1Char('{')) || bssid.contains(QLatin1Char('}')) || !number) {
			note->setText(QStringLiteral("neighbour %1 needs a BSSID, and a channel is a number")
			                  .arg(row + 1));
			return;
		}
	}
	if (id->text().trimmed().isEmpty()) {
		note->setText(QStringLiteral("an access point needs a name: it is the network it "
		              "broadcasts"));
		return;
	}
	if (device->currentText().trimmed().isEmpty()) {
		note->setText(QStringLiteral("an access point needs the radio that runs it"));
		return;
	}
	const bool psk = security->currentData().toString() == QLatin1String("psk");
	const bool radius = security->currentData().toString() == QLatin1String("radius");
	const bool login = security->currentData().toString() == QLatin1String("login");
	/* A certificate is a PEM with its private key, which nobody types into a
	 * line: it is stored first and named here (10.954). */
	if (login && !credential->text().trimmed().startsWith(QStringLiteral("@secret:"))) {
		note->setText(QStringLiteral("an access point taking logins needs its certificate "
		              "named as @secret:NAME: store the key and certificate chain, one PEM, "
		              "with `ncfg secret set NAME`"));
		return;
	}
	if (login && !client_ca->text().trimmed().isEmpty() &&
	    !client_ca->text().trimmed().startsWith(QStringLiteral("@secret:"))) {
		note->setText(QStringLiteral("the CA of the devices' certificates is named as "
		              "@secret:NAME: store its PEM with `ncfg secret set NAME`"));
		return;
	}
	if (radius || login) {
		/* What the compiler would refuse, said here where it can be fixed:
		 * an address, a secret, and each VLAN a number to a bridge. */
		if (radius && (radius_server->text().trimmed().isEmpty() ||
		    radius_server->text().contains(QLatin1Char(' ')))) {
			note->setText(QStringLiteral("a RADIUS access point needs the server's address, "
			              "such as 192.0.2.5 -- hostapd reaches it by address alone"));
			return;
		}
		if (radius && credential->text().trimmed().isEmpty()) {
			note->setText(QStringLiteral("a RADIUS access point needs the secret the server "
			              "knows it by"));
			return;
		}
		const QStringList vlans =
		    radius_vlans->text().simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);
		for (const QString &one : vlans) {
			bool      number = false;
			const int vlan = one.section(QLatin1Char('='), 0, 0).toInt(&number);
			if (!one.contains(QLatin1Char('=')) || !number || vlan < 1 || vlan > 4094 ||
			    one.section(QLatin1Char('='), 1).isEmpty() ||
			    one.section(QLatin1Char('='), 1).contains(QLatin1Char('{'))) {
				note->setText(QStringLiteral("`%1` is not a VLAN and its bridge: write each "
				              "as 10=br-staff, the VLAN 1 to 4094").arg(one));
				return;
			}
		}
	}
	if (psk && typed) {
		const QByteArray octets = credential->text().toUtf8();
		bool printable = true;
		for (const char one : octets) {
			const unsigned char at = static_cast<unsigned char>(one);
			printable = printable && at >= 0x20u && at != 0x7fu;
		}
		if (octets.size() < 8 || octets.size() > 63 || !printable) {
			note->setText(QStringLiteral("a WPA passphrase is 8 to 63 printable octets and this "
			              "one is %1 -- or write @secret:NAME for one stored already")
			                  .arg(octets.size()));
			return;
		}
	}
	if (!regdom->text().trimmed().isEmpty() && regdom->text().trimmed().size() != 2) {
		note->setText(QStringLiteral("a regulatory domain is a two-letter country code, "
		              "such as SE or US"));
		return;
	}
	if (!acl_policy->currentData().toString().isEmpty()
	    && stations->text().trimmed().isEmpty()) {
		note->setText(QStringLiteral("a station list that is empty says something: "
		              "`only these` with nobody on it admits nobody"));
		return;
	}

	QString error;
	const QString name = id->text().trimmed();
	/* The passphrase first, so the block never names a secret that is not
	 * there -- the network dialog's order. Under the name the reference held
	 * where there was one, otherwise `ap-` and the access point's name with
	 * what a secret's name cannot carry made a dash. */
	if ((psk || radius) && typed) {
		QString stored = before.credential.startsWith(QStringLiteral("@secret:"))
		    ? before.credential.mid(QStringLiteral("@secret:").size())
		    : QString();
		if (stored.isEmpty() || stored.contains(QLatin1Char(':'))) {
			stored = (radius ? QStringLiteral("radius-") : QStringLiteral("ap-")) + name;
			for (QChar &one : stored) {
				if (one == QLatin1Char('"') || one == QLatin1Char('\\') ||
				    one == QLatin1Char('/') || one == QLatin1Char(':') ||
				    one == QLatin1Char('.')) {
					one = QLatin1Char('-');
				}
			}
		}
		if (!connection->secret_put(stored, credential->text(), true, &error)) {
			note->setText(error);
			return;
		}
		credential->setText(QStringLiteral("@secret:") + stored);
	}
	if (!connection->config_put(QStringLiteral("access-point-%1").arg(name), block_text(), true,
	        &error)) {
		note->setText(error);
		return;
	}
	/* **The sentence the example file spends a paragraph on.** hostapd beacons
	 * and stations associate; a station then needs an address, a route and a
	 * resolver, which come from the radio's interface block -- its address, and
	 * a `dhcp_server` to lease the stations theirs (0297). An access point whose
	 * radio has neither is one every station associates with and reaches
	 * nothing through. */
	summary = QStringLiteral("wrote access-point-%1: give %2 an address and a dhcp_server "
	              "in its interface if it has none -- stations associate and still need "
	              "one. netcfgd starts it itself. \"share the internet...\" writes all of it "
	              "at once, for a new one.")
	          .arg(name, device->currentText().trimmed());
	accept();
}

void ncfg_access_point_dialog::remove()
{
	const QString question =
	    QStringLiteral("Delete the access point \"%1\"?\n\nThe radio stays configured; what "
	               "goes is the network it offers.")
	        .arg(before.id);
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"), question,
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}

	QString error;
	if (!connection->config_delete(QStringLiteral("access-point-%1").arg(before.id), &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("removed access-point-%1: netcfgd re-read its configuration. "
	              "netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	          .arg(before.id);
	accept();
}
