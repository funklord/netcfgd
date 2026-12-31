/*
 * lease_dialog.cpp -- the dialog described in lease_dialog.h.
 */
#include "lease_dialog.h"

#include "access_point_dialog.h"
#include "firewall_dialog.h"
#include "interface_dialog.h"

#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QPushButton>
#include <QVBoxLayout>

const char *const ncfg_blocked_rule = "blocked-devices";

namespace {

Q_LOGGING_CATEGORY(lease_log, "netcfgd.gui.lease", QtInfoMsg)

/* The rule as this writes it, holding these. */
ncfg_firewall_rule_row blocking(const QStringList &stations)
{
	ncfg_firewall_rule_row rule;

	rule.name = QString::fromLatin1(ncfg_blocked_rule);
	rule.action = QStringLiteral("drop");
	rule.protocol = QStringLiteral("any");
	rule.stations = stations;
	return rule;
}

/* What a chain holding just this rule is written as: two rules that read the
 * same are the same, whatever keys a later netcfgd adds. */
QString as_written(const ncfg_firewall_rule_row &rule)
{
	ncfg_firewall_settings settings;

	settings.forward.rules << rule;
	return ncfg_firewall_block(settings);
}

int place_of(const ncfg_firewall_settings &settings)
{
	for (int at = 0; at < settings.forward.rules.size(); at++) {
		if (settings.forward.rules.at(at).name == QLatin1String(ncfg_blocked_rule)) {
			return at;
		}
	}
	return -1;
}

/* A line under a control that cannot be used, saying why. */
void say_why(QFormLayout *form, QWidget *parent, QWidget *control, const QString &why)
{
	if (why.isEmpty()) {
		return;
	}
	control->setEnabled(false);
	auto *line = new QLabel(why, parent);
	line->setWordWrap(true);
	line->setTextInteractionFlags(Qt::TextSelectableByMouse);
	form->addRow(line);
}

} /* namespace */

bool ncfg_mac_is_made_up(const QString &mac)
{
	bool      number = false;
	const int first = mac.section(QLatin1Char(':'), 0, 0).toInt(&number, 16);

	return number && (first & 0x02) != 0 && (first & 0x01) == 0;
}

QString ncfg_reservation_name(const QString &said, const QString &mac)
{
	QString word;

	for (const QChar one : said.section(QLatin1Char('.'), 0, 0)) {
		const bool plain = one.unicode() < 128 && one.isLetterOrNumber();

		if (plain) {
			word += one;
		} else if (!word.isEmpty() && !word.endsWith(QLatin1Char('-'))) {
			word += QLatin1Char('-');
		}
	}
	word = word.left(63);
	while (word.endsWith(QLatin1Char('-'))) {
		word.chop(1);
	}
	return word.isEmpty() ? QStringLiteral("device-") + QString(mac).remove(QLatin1Char(':')).right(6)
	                      : word;
}

bool ncfg_kept_off(const ncfg_access_point_config &access_point, const QString &mac)
{
	const QStringList each = access_point.stations.split(QLatin1Char(' '), Qt::SkipEmptyParts);

	if (access_point.acl_policy == QLatin1String("deny")) {
		return each.contains(mac, Qt::CaseInsensitive);
	}
	if (access_point.acl_policy != QLatin1String("allow") ||
	    each.contains(mac, Qt::CaseInsensitive)) {
		return false;
	}
	/* A list or a prefix may be what lets it on, which its addresses cannot say. */
	for (const QString &one : each) {
		if (one.startsWith(QLatin1Char('@')) || one.contains(QLatin1Char('*'))) {
			return false;
		}
	}
	return true;
}

bool ncfg_keep_off(ncfg_access_point_config *access_point, const QString &mac, bool off,
    QString *error)
{
	const bool  allowing = access_point->acl_policy == QLatin1String("allow");
	QStringList each = access_point->stations.split(QLatin1Char(' '), Qt::SkipEmptyParts);
	const bool  listing = off != allowing; /* on a deny list, or back on an allow list */
	const auto  is_it = [&mac](const QString &one) {
		return one.compare(mac, Qt::CaseInsensitive) == 0;
	};

	if (listing) {
		if (!each.contains(mac, Qt::CaseInsensitive)) {
			each << mac;
		}
		if (off) {
			access_point->acl_policy = QStringLiteral("deny");
		}
	} else if (each.removeIf(is_it) == 0) {
		*error = ncfg_lease_dialog::tr("The list of %1 decides this device by a host list or a "
		    "manufacturer's prefix, not by its own address: change it in the access point's settings.")
		             .arg(access_point->id);
		return false;
	} else if (each.isEmpty() && allowing) {
		*error = ncfg_lease_dialog::tr("This is the only device %1 lets on, so taking it off would "
		    "leave a wifi nobody can join: change who may associate in the access point's settings.")
		             .arg(access_point->id);
		return false;
	} else if (each.isEmpty()) {
		access_point->acl_policy.clear();
	}
	access_point->stations = each.join(QLatin1Char(' '));
	return true;
}

QStringList ncfg_blocked_devices(const ncfg_firewall_settings &settings)
{
	const int at = place_of(settings);

	return at < 0 ? QStringList() : settings.forward.rules.at(at).stations;
}

bool ncfg_is_blocked(const ncfg_firewall_settings &settings, const QString &mac)
{
	return ncfg_blocked_devices(settings).contains(mac, Qt::CaseInsensitive);
}

bool ncfg_block_device(ncfg_firewall_settings *settings, const QString &mac, bool blocked,
    QString *error)
{
	const int   at = place_of(*settings);
	QStringList stations = ncfg_blocked_devices(*settings);

	if (at >= 0 &&
	    as_written(settings->forward.rules.at(at)) != as_written(blocking(stations))) {
		*error = ncfg_lease_dialog::tr("The firewall's rule \"%1\" has been changed to say more than "
		    "which devices are blocked: change it in the firewall tab.")
		             .arg(QString::fromLatin1(ncfg_blocked_rule));
		return false;
	}
	stations.removeIf(
	    [&mac](const QString &one) { return one.compare(mac, Qt::CaseInsensitive) == 0; });
	if (blocked) {
		stations << mac;
	}
	/* First in the chain: a firewall nearly always opens by accepting what is
	 * established, which would let a blocked device go on with what it has. */
	if (at >= 0) {
		settings->forward.rules.removeAt(at);
	}
	if (!stations.isEmpty()) {
		settings->forward.rules.prepend(blocking(stations));
	}
	return true;
}

ncfg_lease_dialog::ncfg_lease_dialog(ncfg_connection *connection, const ncfg_network_device &device,
    QWidget *parent)
    : QDialog(parent), connection(connection), device(device)
{
	const QString called = !device.reserved_name.isEmpty() ? device.reserved_name
	                       : !device.name.isEmpty()        ? device.name
	                                                       : device.mac;
	setObjectName(QStringLiteral("lease_dialog"));
	setWindowTitle(tr("Device %1").arg(called));

	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();

	auto *who = new QLabel(device.leased ? tr("%1 at %2, on %3").arg(device.mac, device.address,
	                                           device.interface)
	                                     : tr("%1 on %2, holding no address now")
	                                           .arg(device.mac, device.interface),
	    this);
	who->setWordWrap(true);
	who->setTextInteractionFlags(Qt::TextSelectableByMouse);
	form->addRow(who);

	fixed = new qtkit_wrapping_check(tr("Always give it the same address"), this);
	fixed->setObjectName(QStringLiteral("lease_fixed"));
	fixed->setChecked(device.reserved);
	form->addRow(fixed);
	address = new QLineEdit(device.reserved ? device.reserved_address : device.address, this);
	address->setObjectName(QStringLiteral("lease_address"));
	form->addRow(tr("address"), address);
	/* The language names a device in its reservation and nowhere else, so the
	 * name comes with the fixed address. */
	name = new QLineEdit(device.reserved ? device.reserved_name
	                                     : ncfg_reservation_name(device.name, device.mac), this);
	name->setObjectName(QStringLiteral("lease_name"));
	name->setToolTip(tr("What the device is given as its host name, and is found by where this "
	                    "machine answers DNS for the network."));
	form->addRow(tr("name"), name);
	say_why(form, this, fixed, device.no_reservation);

	blocked = new qtkit_wrapping_check(tr("Keep it off the internet"), this);
	blocked->setObjectName(QStringLiteral("lease_blocked"));
	blocked->setChecked(device.blocked);
	form->addRow(blocked);
	say_why(form, this, blocked, device.no_block);

	off_wifi = new qtkit_wrapping_check(tr("Keep it off the wifi \"%1\"").arg(device.access_point), this);
	off_wifi->setObjectName(QStringLiteral("lease_off_wifi"));
	off_wifi->setChecked(device.off_wifi);
	off_wifi->setVisible(!device.access_point.isEmpty());
	form->addRow(off_wifi);
	say_why(form, this, off_wifi, device.access_point.isEmpty() ? QString() : device.no_wifi);

	effect = new QLabel(this);
	effect->setObjectName(QStringLiteral("lease_effect"));
	effect->setWordWrap(true);
	effect->setTextInteractionFlags(Qt::TextSelectableByMouse);
	form->addRow(effect);

	auto *holder = new QWidget(this);
	holder->setLayout(form);
	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(this);
	note->setObjectName(QStringLiteral("lease_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	QPushButton *save = buttons->addButton(tr("Save"), QDialogButtonBox::AcceptRole);
	save->setObjectName(QStringLiteral("lease_save"));
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save, &QPushButton::clicked, this, &ncfg_lease_dialog::submit);
	layout->addWidget(buttons);

	for (QCheckBox *each : { fixed, blocked, off_wifi }) {
		connect(each, &QCheckBox::toggled, this, &ncfg_lease_dialog::show_effect);
	}
	show_effect();
	resize(sizeHint());
}

/* What stands in the configuration once saved, and what a made-up address does
 * to it. */
void ncfg_lease_dialog::show_effect()
{
	QStringList said;

	address->setEnabled(fixed->isEnabled() && fixed->isChecked());
	name->setEnabled(fixed->isEnabled() && fixed->isChecked());
	if (fixed->isChecked()) {
		said << tr("The address and the name are a reservation in %1's DHCP server. The device "
		           "takes them when it next asks for an address.")
		            .arg(device.interface);
	}
	if (blocked->isChecked()) {
		said << tr("The firewall's rule \"%1\" stops everything this machine would pass on for "
		           "it, to the internet and to other networks. It still reaches its own network "
		           "and this machine.")
		            .arg(QString::fromLatin1(ncfg_blocked_rule));
	}
	if (off_wifi->isChecked()) {
		said << tr("The wifi's access list refuses it.");
	}
	if (!said.isEmpty() && ncfg_mac_is_made_up(device.mac)) {
		said << tr("%1 is an address the device made up for itself, as phones do. If it makes up "
		           "another, none of this applies to it any more: turn off the private or random "
		           "address for this wifi on the device.")
		            .arg(device.mac);
	}
	effect->setText(said.isEmpty() ? tr("Nothing is kept about this device.")
	                               : said.join(QStringLiteral("\n\n")));
}

bool ncfg_lease_dialog::save_address(QString *error)
{
	ncfg_interface_config::reservation wanted;

	if (fixed->isChecked()) {
		wanted.name = name->text().trimmed();
		wanted.mac = device.mac;
		wanted.address = address->text().trimmed();
		if (wanted.name.isEmpty() || wanted.address.isEmpty()) {
			*error = tr("A fixed address needs the address and a name.");
			return false;
		}
	}
	if (fixed->isChecked() == device.reserved && wanted.name == device.reserved_name &&
	    wanted.address == device.reserved_address) {
		return true;
	}
	ncfg_interface_dialog writer(connection, device.interface);
	if (!writer.save_reservation(device.mac, wanted, error)) {
		return false;
	}
	device.reserved = fixed->isChecked();
	device.reserved_name = wanted.name;
	device.reserved_address = wanted.address;
	written << (device.reserved ? tr("its fixed address") : tr("no fixed address any more"));
	return true;
}

bool ncfg_lease_dialog::save_block(QString *error)
{
	ncfg_firewall_settings settings;

	if (blocked->isChecked() == device.blocked) {
		return true;
	}
	/* Read again: the block is written whole, and what the tab read may be old. */
	if (!connection->firewall(&settings, error) ||
	    !ncfg_block_device(&settings, device.mac, blocked->isChecked(), error) ||
	    !ncfg_firewall_write(connection, settings, error)) {
		return false;
	}
	device.blocked = blocked->isChecked();
	written << (device.blocked ? tr("kept off the internet") : tr("let on the internet again"));
	return true;
}

bool ncfg_lease_dialog::save_wifi(QString *error)
{
	QList<ncfg_access_point_config> access_points;

	if (device.access_point.isEmpty() || off_wifi->isChecked() == device.off_wifi) {
		return true;
	}
	if (!connection->access_points(&access_points, error)) {
		return false;
	}
	for (ncfg_access_point_config &one : access_points) {
		if (one.id != device.access_point) {
			continue;
		}
		if (!ncfg_keep_off(&one, device.mac, off_wifi->isChecked(), error)) {
			return false;
		}
		ncfg_access_point_dialog writer(connection, one);
		if (!writer.save(error)) {
			return false;
		}
		device.off_wifi = off_wifi->isChecked();
		written << (device.off_wifi ? tr("kept off the wifi") : tr("let on the wifi again"));
		return true;
	}
	*error = tr("There is no access point \"%1\" any more.").arg(device.access_point);
	return false;
}

void ncfg_lease_dialog::submit()
{
	QString    error;
	const bool saved = save_address(&error) && save_block(&error) && save_wifi(&error);

	if (!saved) {
		qCWarning(lease_log, "what is kept about a device was not all written: %s", qPrintable(error));
		note->setText(written.isEmpty()
		                  ? error
		                  : tr("Written: %1. The rest was not: %2")
		                        .arg(written.join(QStringLiteral(", ")), error));
		return;
	}
	if (written.isEmpty()) {
		reject();
		return;
	}
	qCInfo(lease_log, "wrote what is kept about a device on %s: %s", qPrintable(device.interface),
	    qPrintable(written.join(QStringLiteral(", "))));
	summary = tr("Written for %1: %2.").arg(device.mac, written.join(QStringLiteral(", ")));
	accept();
}
