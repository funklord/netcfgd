/*
 * switch_dialog.cpp -- the editor described in switch_dialog.h.
 *
 * Saved as `conf.d/managed_switch-NAME.conf` on this host: a switch is the
 * host's that reaches it (10.1117), so the drop-in is this host's alone.
 */
#include "switch_dialog.h"

#include "fixed_name.h"
#include "in_window.h"
#include "layout.h"

#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_fit.h>

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {

const QLoggingCategory &switch_dialog_log()
{
	static const QLoggingCategory category("netcfgd.gui.switch", QtInfoMsg);

	return category;
}

/* The ports table's columns. */
enum { PORT_NAME, PORT_UNTAGGED, PORT_TAGGED, PORT_ALIAS, PORT_POE, PORT_ENABLED, PORT_COLUMNS };
/* The VLAN table's. */
enum { VLAN_VID, VLAN_NAME, VLAN_WANTED, VLAN_COLUMNS };

/* What a save or a delete came back with. */
struct written {
	bool    ok = false;
	QString error;
};

QString secret_shown(const QString &reference)
{
	return reference.startsWith(QStringLiteral("@secret:")) ? reference.mid(8) : reference;
}

QString secret_written(const QString &typed)
{
	const QString name = typed.trimmed();

	return name.isEmpty() || name.startsWith(QStringLiteral("@secret:"))
	           ? name
	           : QStringLiteral("@secret:") + name;
}

QStringList words_of(const QString &text)
{
	return text.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
}

QString quoted_list(const QStringList &items)
{
	QStringList quoted;

	for (const QString &one : items) {
		quoted << ncfg_config_quoted(one);
	}
	return QStringLiteral("[%1]").arg(quoted.join(QStringLiteral(", ")));
}

/* A choice the block may leave to the switch: leave, then the two words. */
qtkit_combo_box *choice_box(QWidget *parent, const QString &object, const QString &on,
                            const QString &off, int value)
{
	auto *box = new qtkit_combo_box(parent);
	box->setObjectName(object);
	box->addItem(QCoreApplication::translate("ncfg_switch_dialog", "leave"), -1);
	box->addItem(on, 1);
	box->addItem(off, 0);
	box->setCurrentIndex(qMax(0, box->findData(value)));
	return box;
}

} /* namespace */

QString ncfg_config_quoted(const QString &text)
{
	QString out = text;

	out.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
	out.replace(QLatin1Char('"'), QStringLiteral("\\\""));
	out.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
	out.replace(QLatin1Char('\t'), QStringLiteral("\\t"));
	return QStringLiteral("\"%1\"").arg(out);
}

QString ncfg_switch_block(const ncfg_managed_switch_row &sw)
{
	QString block = QStringLiteral("managed_switch %1 {\n\taddress = %2\n")
	                    .arg(ncfg_config_quoted(sw.name), ncfg_config_quoted(sw.address));
	QStringList snmp;
	if (!sw.snmp_version.isEmpty()) {
		snmp << QStringLiteral("version = %1").arg(ncfg_config_quoted(sw.snmp_version));
	}
	if (sw.port > 0) {
		snmp << QStringLiteral("port = %1").arg(sw.port);
	}
	if (!sw.snmp_user.isEmpty()) {
		snmp << QStringLiteral("user = %1").arg(ncfg_config_quoted(sw.snmp_user));
	}
	if (!sw.snmp_auth.isEmpty()) {
		snmp << QStringLiteral("auth = %1").arg(ncfg_config_quoted(sw.snmp_auth));
	}
	if (!sw.snmp_privacy.isEmpty()) {
		snmp << QStringLiteral("privacy = %1").arg(ncfg_config_quoted(sw.snmp_privacy));
	}
	if (!sw.auth_secret.isEmpty()) {
		snmp << QStringLiteral("auth_secret = %1").arg(ncfg_config_quoted(sw.auth_secret));
	}
	if (!sw.privacy_secret.isEmpty()) {
		snmp << QStringLiteral("privacy_secret = %1").arg(ncfg_config_quoted(sw.privacy_secret));
	}
	if (!sw.community_secret.isEmpty()) {
		snmp << QStringLiteral("community_secret = %1").arg(ncfg_config_quoted(sw.community_secret));
	}
	if (!snmp.isEmpty()) {
		block += QStringLiteral("\tsnmp {\n\t\t%1\n\t}\n").arg(snmp.join(QStringLiteral("\n\t\t")));
	}
	if (!sw.uplinks.isEmpty()) {
		block += QStringLiteral("\tuplinks = %1\n").arg(quoted_list(sw.uplinks));
	}
	if (!sw.vlans.isEmpty()) {
		block += QStringLiteral("\tvlans = %1\n").arg(quoted_list(sw.vlans));
	}
	if (!sw.vlan_names.isEmpty()) {
		block += QStringLiteral("\tvlan_names = %1\n").arg(quoted_list(sw.vlan_names));
	}
	if (sw.management_vlan > 0) {
		block += QStringLiteral("\tmanagement_vlan = %1\n").arg(sw.management_vlan);
	}
	if (sw.has_system_name) {
		block += QStringLiteral("\tsystem_name = %1\n").arg(ncfg_config_quoted(sw.system_name));
	}
	if (sw.has_location) {
		block += QStringLiteral("\tlocation = %1\n").arg(ncfg_config_quoted(sw.location));
	}
	if (sw.has_contact) {
		block += QStringLiteral("\tcontact = %1\n").arg(ncfg_config_quoted(sw.contact));
	}
	for (const ncfg_switch_port_block_row &port : sw.ports) {
		QStringList keys;
		if (port.has_alias) {
			keys << QStringLiteral("alias = %1").arg(ncfg_config_quoted(port.alias));
		}
		if (port.poe >= 0) {
			keys << QStringLiteral("poe = %1").arg(port.poe ? QStringLiteral("true")
			                                                : QStringLiteral("false"));
		}
		if (port.enabled >= 0) {
			keys << QStringLiteral("enabled = %1").arg(port.enabled ? QStringLiteral("true")
			                                                        : QStringLiteral("false"));
		}
		if (!keys.isEmpty()) {
			block += QStringLiteral("\tport %1 { %2 }\n")
			             .arg(ncfg_config_quoted(port.name), keys.join(QStringLiteral("; ")));
		}
	}
	if (sw.save) {
		block += QStringLiteral("\tsave = true\n");
	}
	return block + QStringLiteral("}\n");
}

ncfg_switch_dialog::ncfg_switch_dialog(ncfg_connection *connection,
                                       const ncfg_managed_switch_row &existing,
                                       const QStringList &secrets, QWidget *parent)
    : QDialog(parent), connection(connection), before(existing),
      write(connection, this, "switch save", [this](const QString &said) {
	      /* Past a second, how long; empty where the answer was dropped, the
	       * connection opened again meanwhile, and nothing is to follow. */
	      if (!said.isEmpty()) {
		      note->setText(said);
		      return;
	      }
	      save_button->setEnabled(true);
	      if (drop_button) {
		      drop_button->setEnabled(true);
	      }
	      note->setText(tr("The connection to netcfgd was opened again before it answered: "
	                       "whether it was saved, the list says once it is read again."));
      })
{
	setWindowTitle(before.name.isEmpty() ? tr("New managed switch")
	                                     : tr("Managed switch %1").arg(before.name));
	auto *layout = new QVBoxLayout(this);
	auto *holder = new QWidget(this);
	auto *content = new QVBoxLayout(holder);
	auto *form = new QFormLayout();

	name = new QLineEdit(before.name, holder);
	name->setObjectName(QStringLiteral("switch_name"));
	name->setPlaceholderText(tr("core -- what this host calls the switch"));
	ncfg_fix_name(name, !before.name.isEmpty(), tr("switch"));
	form->addRow(tr("name"), name);

	address = new QLineEdit(before.address, holder);
	address->setObjectName(QStringLiteral("switch_address"));
	address->setPlaceholderText(tr("10.0.0.2 -- where this host reaches its SNMP agent"));
	form->addRow(tr("address"), address);

	version = new qtkit_combo_box(holder);
	version->setObjectName(QStringLiteral("switch_version"));
	version->addItem(tr("3, with a user (the default)"), QString());
	version->addItem(tr("2c, with a community"), QStringLiteral("2c"));
	version->setCurrentIndex(before.snmp_version == QStringLiteral("2c") ? 1 : 0);
	form->addRow(tr("SNMP"), version);

	snmp_port = new QSpinBox(holder);
	snmp_port->setObjectName(QStringLiteral("switch_snmp_port"));
	snmp_port->setRange(0, 65535);
	snmp_port->setSpecialValueText(tr("161"));
	snmp_port->setValue(before.port);
	form->addRow(tr("UDP port"), snmp_port);

	user = new QLineEdit(before.snmp_user, holder);
	user->setObjectName(QStringLiteral("switch_user"));
	user->setPlaceholderText(tr("netcfgd -- the SNMPv3 user"));
	form->addRow(tr("user"), user);

	auth = new qtkit_combo_box(holder);
	auth->setObjectName(QStringLiteral("switch_auth"));
	auth->addItem(tr("SHA-256 (the default)"), QString());
	for (const char *word : { "sha", "sha224", "sha384", "sha512" }) {
		auth->addItem(QString::fromLatin1(word), QString::fromLatin1(word));
	}
	auth->setCurrentIndex(qMax(0, auth->findData(before.snmp_auth == QStringLiteral("sha256")
	                                                 ? QString() : before.snmp_auth)));
	form->addRow(tr("authentication"), auth);

	privacy = new qtkit_combo_box(holder);
	privacy->setObjectName(QStringLiteral("switch_privacy"));
	privacy->addItem(tr("AES-128 (the default)"), QString());
	privacy->addItem(tr("none"), QStringLiteral("none"));
	privacy->setCurrentIndex(before.snmp_privacy == QStringLiteral("none") ? 1 : 0);
	form->addRow(tr("privacy"), privacy);

	/* By the name of a stored secret, never its value: the block holds a
	 * reference and the store holds the password (10.1117). */
	auth_secret = new qtkit_choice_edit(secrets, holder);
	auth_secret->setObjectName(QStringLiteral("switch_auth_secret"));
	auth_secret->setText(secret_shown(before.auth_secret));
	auth_secret->setPlaceholderText(tr("core-auth -- a stored secret's name"));
	form->addRow(tr("authentication secret"), auth_secret);
	privacy_secret = new qtkit_choice_edit(secrets, holder);
	privacy_secret->setObjectName(QStringLiteral("switch_privacy_secret"));
	privacy_secret->setText(secret_shown(before.privacy_secret));
	privacy_secret->setPlaceholderText(tr("core-privacy -- a stored secret's name"));
	form->addRow(tr("privacy secret"), privacy_secret);
	community_secret = new qtkit_choice_edit(secrets, holder);
	community_secret->setObjectName(QStringLiteral("switch_community_secret"));
	community_secret->setText(secret_shown(before.community_secret));
	community_secret->setPlaceholderText(tr("a stored secret's name, for SNMP 2c"));
	form->addRow(tr("community secret"), community_secret);

	uplinks = new QLineEdit(before.uplinks.join(QStringLiteral(", ")), holder);
	uplinks->setObjectName(QStringLiteral("switch_uplinks"));
	uplinks->setPlaceholderText(tr("24 -- the ports this host reaches the switch through"));
	uplinks->setToolTip(tr("A change that takes the management VLAN off one of these, moves "
	                       "its PVID or disables it is refused: nothing could undo it."));
	form->addRow(tr("uplinks"), uplinks);

	management_vlan = new QSpinBox(holder);
	management_vlan->setObjectName(QStringLiteral("switch_management_vlan"));
	management_vlan->setRange(0, 4094);
	management_vlan->setSpecialValueText(tr("1"));
	management_vlan->setValue(before.management_vlan);
	form->addRow(tr("management VLAN"), management_vlan);

	system_name = new QLineEdit(before.system_name, holder);
	system_name->setObjectName(QStringLiteral("switch_system_name"));
	system_name->setPlaceholderText(tr("blank leaves the switch's"));
	form->addRow(tr("system name"), system_name);
	location = new QLineEdit(before.location, holder);
	location->setObjectName(QStringLiteral("switch_location"));
	location->setPlaceholderText(tr("blank leaves the switch's"));
	form->addRow(tr("location"), location);
	contact = new QLineEdit(before.contact, holder);
	contact->setObjectName(QStringLiteral("switch_contact"));
	contact->setPlaceholderText(tr("blank leaves the switch's"));
	form->addRow(tr("contact"), contact);

	save_on_switch = new QCheckBox(tr("save what is set, so it outlives the switch's restart"),
	                               holder);
	save_on_switch->setObjectName(QStringLiteral("switch_save"));
	save_on_switch->setChecked(before.save);
	form->addRow(QString(), save_on_switch);
	content->addLayout(form);

	/* The VLANs the block sets. Only these are managed: others on the switch
	 * are left, and one written "must not exist" is taken away. */
	auto *vlans_label = new QLabel(tr("VLANs this block sets"), holder);
	content->addWidget(vlans_label);
	vlans = new QTableWidget(0, VLAN_COLUMNS, holder);
	vlans->setObjectName(QStringLiteral("switch_vlans"));
	vlans->setHorizontalHeaderLabels({ tr("VID"), tr("name"), tr("on the switch") });
	vlans->verticalHeader()->setVisible(false);
	vlans->horizontalHeader()->setStretchLastSection(true);
	content->addWidget(vlans);
	auto *vlan_row = new QHBoxLayout();
	auto *vlan_add = new QPushButton(tr("add VLAN"), holder);
	vlan_add->setObjectName(QStringLiteral("switch_vlan_add"));
	auto *vlan_drop = new QPushButton(tr("remove VLAN"), holder);
	vlan_drop->setObjectName(QStringLiteral("switch_vlan_drop"));
	auto *from_switch = new QPushButton(tr("start from what the switch holds"), holder);
	from_switch->setObjectName(QStringLiteral("switch_from_switch"));
	from_switch->setEnabled(before.observed && before.reachable);
	from_switch->setToolTip(tr("Every VLAN the switch holds, and each port's part in it, as "
	                           "`ncfg switch show` prints them"));
	vlan_row->addWidget(vlan_add);
	vlan_row->addWidget(vlan_drop);
	vlan_row->addWidget(from_switch);
	vlan_row->addStretch(1);
	content->addLayout(vlan_row);

	auto *ports_label = new QLabel(tr("Ports: the VLAN each is untagged in (its PVID) and those "
	                                  "it carries tagged, by VID"),
	                               holder);
	ports_label->setWordWrap(true);
	content->addWidget(ports_label);
	ports = new QTableWidget(0, PORT_COLUMNS, holder);
	ports->setObjectName(QStringLiteral("switch_ports"));
	ports->setHorizontalHeaderLabels(
	    { tr("port"), tr("untagged"), tr("tagged"), tr("alias"), tr("PoE"), tr("state") });
	ports->verticalHeader()->setVisible(false);
	ports->horizontalHeader()->setStretchLastSection(true);
	content->addWidget(ports, 1);
	auto *port_row = new QHBoxLayout();
	auto *port_add = new QPushButton(tr("add port"), holder);
	port_add->setObjectName(QStringLiteral("switch_port_add"));
	port_add->setToolTip(tr("A port the switch has not been read with yet, by its ifName"));
	port_row->addWidget(port_add);
	port_row->addStretch(1);
	content->addLayout(port_row);
	content->addStretch(1);

	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(tr("Saved on this host, which reaches the switch. A VLAN no port is in "
	                     "cannot be one that exists: set it to \"must not exist\" to take it "
	                     "away. Plan shows what would be set."),
	                  this);
	note->setObjectName(QStringLiteral("switch_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	save_button = buttons->addButton(tr("Save"), QDialogButtonBox::AcceptRole);
	save_button->setObjectName(QStringLiteral("switch_save_button"));
	if (!before.name.isEmpty()) {
		drop_button = buttons->addButton(tr("delete"), QDialogButtonBox::DestructiveRole);
		drop_button->setObjectName(QStringLiteral("switch_remove"));
		connect(drop_button, &QPushButton::clicked, this, &ncfg_switch_dialog::remove);
	}
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save_button, &QPushButton::clicked, this, &ncfg_switch_dialog::submit);
	connect(vlan_add, &QPushButton::clicked, this, &ncfg_switch_dialog::add_vlan);
	connect(vlan_drop, &QPushButton::clicked, this, &ncfg_switch_dialog::drop_vlan);
	connect(from_switch, &QPushButton::clicked, this, &ncfg_switch_dialog::start_from_switch);
	connect(port_add, &QPushButton::clicked, this, [this]() {
		bool          ok = false;
		const QString port = ncfg_ask_text(this, tr("Add a port"), tr("the port's ifName"),
		                                   QLineEdit::Normal, QString(), &ok)
		                         .trimmed();
		if (ok && !port.isEmpty()) {
			add_port_row(port);
		}
	});
	layout->addWidget(buttons);

	/* The block's VLANs and ports; every port the switch was read with, so a
	 * new membership is chosen rather than typed. */
	const QMap<int, QString> named = ncfg_switch_vlan_names(before.vlan_names);
	for (const QString &line : before.vlans) {
		QStringList untagged;
		QStringList tagged;
		const int   vid = ncfg_switch_vlan_line(line, &untagged, &tagged);
		if (vid) {
			add_vlan_row(vid, named.value(vid), !untagged.isEmpty() || !tagged.isEmpty());
		}
	}
	for (const ncfg_switch_port_seen_row &port : before.seen_ports) {
		add_port_row(port.name);
	}
	for (const ncfg_switch_port_block_row &port : before.ports) {
		add_port_row(port.name);
	}
	for (const QString &port : before.uplinks) {
		add_port_row(port);
	}
	fill_ports(ncfg_switch_memberships(before.vlans));
	ncfg_resize_to_screen(this);
}

void ncfg_switch_dialog::add_vlan_row(int vid, const QString &vlan_name, bool wanted)
{
	const int row = vlans->rowCount();
	vlans->insertRow(row);
	vlans->setItem(row, VLAN_VID, new QTableWidgetItem(vid > 0 ? QString::number(vid) : QString()));
	vlans->setItem(row, VLAN_NAME, new QTableWidgetItem(vlan_name));
	auto *box = new qtkit_combo_box(vlans);
	box->setObjectName(QStringLiteral("switch_vlan_wanted_%1").arg(row));
	box->addItem(tr("exists"), true);
	box->addItem(tr("must not exist"), false);
	box->setCurrentIndex(wanted ? 0 : 1);
	vlans->setCellWidget(row, VLAN_WANTED, box);
}

void ncfg_switch_dialog::add_port_row(const QString &port)
{
	for (int row = 0; row < ports->rowCount(); row++) {
		if (ports->item(row, PORT_NAME) && ports->item(row, PORT_NAME)->text() == port) {
			return;
		}
	}
	const int row = ports->rowCount();
	ncfg_switch_port_block_row block;
	for (const ncfg_switch_port_block_row &one : before.ports) {
		if (one.name == port) {
			block = one;
		}
	}
	ports->insertRow(row);
	auto *name_item = new QTableWidgetItem(port);
	name_item->setFlags(name_item->flags() & ~Qt::ItemIsEditable);
	ports->setItem(row, PORT_NAME, name_item);
	ports->setItem(row, PORT_UNTAGGED, new QTableWidgetItem());
	ports->setItem(row, PORT_TAGGED, new QTableWidgetItem());
	auto *alias_item = new QTableWidgetItem(block.alias);
	/* Whether the block wrote one, "" included, so a Save keeps that. */
	alias_item->setData(Qt::UserRole, block.has_alias);
	ports->setItem(row, PORT_ALIAS, alias_item);
	ports->setCellWidget(row, PORT_POE, choice_box(ports, QStringLiteral("switch_port_poe_%1").arg(port),
	                                               tr("on"), tr("off"), block.poe));
	ports->setCellWidget(row, PORT_ENABLED,
	                     choice_box(ports, QStringLiteral("switch_port_enabled_%1").arg(port),
	                                tr("up"), tr("down"), block.enabled));
}

void ncfg_switch_dialog::fill_ports(const QMap<QString, ncfg_switch_membership> &held)
{
	for (auto at = held.cbegin(); at != held.cend(); ++at) {
		add_port_row(at.key());
	}
	for (int row = 0; row < ports->rowCount(); row++) {
		const ncfg_switch_membership one = held.value(ports->item(row, PORT_NAME)->text());
		ports->item(row, PORT_UNTAGGED)->setText(one.untagged ? QString::number(one.untagged)
		                                                      : QString());
		ports->item(row, PORT_TAGGED)->setText(ncfg_switch_vids_text(one.tagged));
	}
}

void ncfg_switch_dialog::add_vlan()
{
	add_vlan_row(0, QString(), true);
	vlans->setCurrentCell(vlans->rowCount() - 1, VLAN_VID);
	vlans->editItem(vlans->item(vlans->rowCount() - 1, VLAN_VID));
}

void ncfg_switch_dialog::drop_vlan()
{
	if (vlans->currentRow() >= 0) {
		vlans->removeRow(vlans->currentRow());
	}
}

void ncfg_switch_dialog::start_from_switch()
{
	QList<int>               vids;
	const QMap<QString, ncfg_switch_membership> held = ncfg_switch_memberships(before.seen_vlans,
	                                                                           &vids);
	const QMap<int, QString> named = ncfg_switch_vlan_names(before.seen_vlan_names);

	vlans->setRowCount(0);
	for (int vid : vids) {
		add_vlan_row(vid, named.value(vid), true);
	}
	fill_ports(held);
	qCInfo(switch_dialog_log(), "switch %s: the form was started from the %lld VLAN(s) it holds",
	       qUtf8Printable(before.name), (long long)vids.size());
	note->setText(tr("The form holds the %n VLAN(s) the switch holds: saved, the block sets all "
	                 "of them, as they are.", nullptr, int(vids.size())));
}

bool ncfg_switch_dialog::compose(ncfg_managed_switch_row *out, QString *why) const
{
	static const QRegularExpression plain(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.-]*$"));
	ncfg_managed_switch_row         sw = before;

	sw.name = name->text().trimmed();
	sw.address = address->text().trimmed();
	if (!plain.match(sw.name).hasMatch()) {
		*why = tr("a switch needs a name: letters, digits, `.`, `-` or `_`");
		return false;
	}
	if (sw.address.isEmpty()) {
		*why = tr("a switch needs the address this host reaches it at");
		return false;
	}
	sw.snmp_version = version->currentData().toString();
	sw.port = snmp_port->value();
	sw.snmp_user = user->text().trimmed();
	sw.snmp_auth = auth->currentData().toString();
	sw.snmp_privacy = privacy->currentData().toString();
	sw.auth_secret = secret_written(auth_secret->text());
	sw.privacy_secret = secret_written(privacy_secret->text());
	sw.community_secret = secret_written(community_secret->text());
	sw.uplinks = words_of(uplinks->text());
	sw.management_vlan = management_vlan->value();
	/* Blank leaves the switch's, unless the block wrote it blank. */
	sw.has_system_name = !system_name->text().isEmpty() || (before.has_system_name &&
	                                                       before.system_name.isEmpty());
	sw.system_name = system_name->text();
	sw.has_location = !location->text().isEmpty() || (before.has_location &&
	                                                 before.location.isEmpty());
	sw.location = location->text();
	sw.has_contact = !contact->text().isEmpty() || (before.has_contact && before.contact.isEmpty());
	sw.contact = contact->text();
	sw.save = save_on_switch->isChecked();

	QList<int>  wanted;
	QList<int>  gone;
	QStringList names;
	for (int row = 0; row < vlans->rowCount(); row++) {
		bool          ok = false;
		const QString text = vlans->item(row, VLAN_VID) ? vlans->item(row, VLAN_VID)->text().trimmed()
		                                                : QString();
		const int     vid = text.toInt(&ok);
		if (!ok || vid < 1 || vid > 4094) {
			*why = tr("\"%1\" is not a VLAN: a VID is 1 to 4094").arg(text);
			return false;
		}
		if (wanted.contains(vid) || gone.contains(vid)) {
			*why = tr("VLAN %1 is in the list twice").arg(vid);
			return false;
		}
		auto *box = qobject_cast<qtkit_combo_box *>(vlans->cellWidget(row, VLAN_WANTED));
		if (box && !box->currentData().toBool()) {
			if (vid == 1) {
				*why = tr("VLAN 1 cannot be taken away: every switch keeps it");
				return false;
			}
			gone << vid;
			continue;
		}
		wanted << vid;
		const QString vlan_name = vlans->item(row, VLAN_NAME) ? vlans->item(row, VLAN_NAME)->text().trimmed()
		                                                      : QString();
		if (!vlan_name.isEmpty()) {
			names << QStringLiteral("%1: %2").arg(vid).arg(vlan_name);
		}
	}

	QMap<QString, ncfg_switch_membership> held;
	QStringList                           order;
	sw.ports.clear();
	for (int row = 0; row < ports->rowCount(); row++) {
		const QString          port = ports->item(row, PORT_NAME)->text();
		ncfg_switch_membership one;
		QString                bad;
		const QString          untagged = ports->item(row, PORT_UNTAGGED)->text().trimmed();

		order << port;
		if (!untagged.isEmpty()) {
			bool ok = false;
			one.untagged = untagged.toInt(&ok);
			if (!ok || !wanted.contains(one.untagged)) {
				*why = tr("port %1 is untagged in \"%2\", which is not a VLAN this block sets")
				           .arg(port, untagged);
				return false;
			}
		}
		if (!ncfg_switch_vids_read(ports->item(row, PORT_TAGGED)->text(), &one.tagged, &bad)) {
			*why = tr("port %1 carries \"%2\" tagged, which is not a VID").arg(port, bad);
			return false;
		}
		for (int vid : one.tagged) {
			if (!wanted.contains(vid)) {
				*why = tr("port %1 carries VLAN %2 tagged, which is not a VLAN this block sets")
				           .arg(port)
				           .arg(vid);
				return false;
			}
		}
		if (one.untagged || !one.tagged.isEmpty()) {
			held.insert(port, one);
		}
		ncfg_switch_port_block_row block;
		const QTableWidgetItem    *alias = ports->item(row, PORT_ALIAS);
		block.name = port;
		block.alias = alias->text();
		block.has_alias = !block.alias.isEmpty() || alias->data(Qt::UserRole).toBool();
		auto *poe = qobject_cast<qtkit_combo_box *>(ports->cellWidget(row, PORT_POE));
		auto *enabled = qobject_cast<qtkit_combo_box *>(ports->cellWidget(row, PORT_ENABLED));
		block.poe = poe ? poe->currentData().toInt() : -1;
		block.enabled = enabled ? enabled->currentData().toInt() : -1;
		if (block.has_alias || block.poe >= 0 || block.enabled >= 0) {
			sw.ports << block;
		}
	}
	/* The switch's own order where it was read; else by name, digits as
	 * numbers, so p2 comes before p10 and a line reads as the front panel. */
	QStringList seen_order;
	for (const ncfg_switch_port_seen_row &port : before.seen_ports) {
		seen_order << port.name;
	}
	std::sort(order.begin(), order.end(), [&seen_order](const QString &a, const QString &b) {
		const qsizetype at_a = seen_order.indexOf(a);
		const qsizetype at_b = seen_order.indexOf(b);
		if (at_a >= 0 || at_b >= 0) {
			return at_b < 0 || (at_a >= 0 && at_a < at_b);
		}
		static const QRegularExpression tail(QStringLiteral("^(.*?)([0-9]*)$"));
		const QRegularExpressionMatch   left = tail.match(a);
		const QRegularExpressionMatch   right = tail.match(b);
		if (left.captured(1) != right.captured(1)) {
			return left.captured(1) < right.captured(1);
		}
		return left.captured(2).toLongLong() < right.captured(2).toLongLong();
	});
	sw.vlans.clear();
	QList<int> every = wanted + gone;
	std::sort(every.begin(), every.end());
	for (int vid : every) {
		const QString line = gone.contains(vid) ? QStringLiteral("%1:").arg(vid)
		                                        : ncfg_switch_line_for(vid, held, order);
		if (!gone.contains(vid) && line.endsWith(QLatin1Char(':'))) {
			*why = tr("VLAN %1 has no port: one with none is one that must not exist. Give it "
			          "a port, or choose \"must not exist\".")
			           .arg(vid);
			return false;
		}
		sw.vlans << line;
	}
	sw.vlan_names = names;
	if (!wanted.isEmpty() && sw.uplinks.isEmpty()) {
		*why = tr("a switch whose VLANs are set needs its uplinks: the ports this host reaches "
		          "it through, which a change may not cut");
		return false;
	}
	if (sw.snmp_version == QStringLiteral("2c")) {
		if (sw.community_secret.isEmpty()) {
			*why = tr("SNMP 2c needs a community secret");
			return false;
		}
	} else if (sw.snmp_user.isEmpty() || sw.auth_secret.isEmpty() ||
	           (sw.snmp_privacy != QStringLiteral("none") && sw.privacy_secret.isEmpty())) {
		*why = tr("SNMPv3 needs a user, an authentication secret and, unless privacy is none, a "
		          "privacy secret");
		return false;
	}
	*out = sw;
	return true;
}

void ncfg_switch_dialog::send(const QString &drop_in, const QString &text, bool deleting)
{
	const bool replace = !before.name.isEmpty();

	save_button->setEnabled(false);
	if (drop_button) {
		drop_button->setEnabled(false);
	}
	note->setText(deleting ? tr("deleting...") : tr("saving..."));
	qCInfo(switch_dialog_log(), "switch: %s %s", deleting ? "deleting" : "writing",
	       qUtf8Printable(drop_in));
	write.start<written>(QString(), [drop_in, text, replace, deleting](ncfg_connection &writer) {
		written got;
		got.ok = deleting ? writer.config_delete(drop_in, &got.error)
		                  : writer.config_put(drop_in, text, replace, &got.error);
		return got;
	}, [this, drop_in, deleting](const written &got) {
		save_button->setEnabled(true);
		if (drop_button) {
			drop_button->setEnabled(true);
		}
		if (!got.ok) {
			qCInfo(switch_dialog_log(), "switch: %s was refused: %s", qUtf8Printable(drop_in),
			       qUtf8Printable(got.error));
			note->setText(got.error);
			return;
		}
		summary = deleting ? tr("removed %1: netcfgd re-read its configuration. The switch "
		                        "keeps what was set on it.")
		                         .arg(drop_in)
		                   : tr("wrote %1: netcfgd re-read its configuration. The plan says "
		                        "what would be set on the switch; apply sets it.")
		                         .arg(drop_in);
		accept();
	});
}

void ncfg_switch_dialog::submit()
{
	ncfg_managed_switch_row sw;
	QString                 why;

	if (write.reading()) {
		return;
	}
	if (!compose(&sw, &why)) {
		note->setText(why);
		return;
	}
	send(QStringLiteral("managed_switch-%1").arg(sw.name), ncfg_switch_block(sw), false);
}

void ncfg_switch_dialog::remove()
{
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"),
	                tr("Delete the switch \"%1\" from this host's configuration?\n\nWhat was set "
	                   "on the switch stays there: netcfgd stops setting it, and undoes nothing.")
	                    .arg(before.name),
	                QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (write.reading() || ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	send(QStringLiteral("managed_switch-%1").arg(before.name), QString(), true);
}
