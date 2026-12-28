/*
 * zone_dialog.cpp -- the editor described in zone_dialog.h.
 *
 * Saved as `conf.d/zone-NAME.conf` on this host. A zone is the estate's, so
 * the same drop-in belongs on every host -- `ncfg config put --at estate`
 * carries it there -- and this dialog says so rather than doing it, since a
 * change to every machine is the operator's to send.
 */
#include "zone_dialog.h"
#include "fixed_name.h"
#include "in_window.h"
#include "word_checks.h"

#include <qtkit/qtkit_fit.h>

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QHBoxLayout>
#include <QComboBox>
#include <QSpinBox>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>

QString ncfg_zone_block(const ncfg_zone_row &zone)
{
	QStringList quoted;
	for (const QString &one : zone.reach) {
		quoted << QStringLiteral("\"%1\"").arg(one);
	}
	QString block = QStringLiteral("zone \"%1\" {\n\treach = [%2]\n")
	                    .arg(zone.name, quoted.join(QStringLiteral(", ")));
	if (!zone.hosts.isEmpty()) {
		QStringList addresses;
		for (const QString &one : zone.hosts) {
			addresses << QStringLiteral("\"%1\"").arg(one);
		}
		block += QStringLiteral("\thosts = [%1]\n").arg(addresses.join(QStringLiteral(", ")));
	}
	if (!zone.clients.isEmpty()) {
		QStringList macs;
		for (const QString &one : zone.clients) {
			macs << QStringLiteral("\"%1\"").arg(one);
		}
		block += QStringLiteral("\tclients = [%1]\n").arg(macs.join(QStringLiteral(", ")));
	}
	if (!zone.client_limit.isEmpty()) {
		block += QStringLiteral("\tclient_limit = \"%1\"\n").arg(zone.client_limit);
	}
	return block + QStringLiteral("}\n");
}

ncfg_zone_dialog::ncfg_zone_dialog(ncfg_connection *connection, const ncfg_zone_row &existing,
    QWidget *parent)
    : QDialog(parent), connection(connection), before(existing.name)
{
	setWindowTitle(before.isEmpty() ? QStringLiteral("New zone")
	                                : QStringLiteral("Zone %1").arg(before));
	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();

	name = new QLineEdit(existing.name, this);
	name->setObjectName(QStringLiteral("zone_name"));
	name->setPlaceholderText(QStringLiteral("guest -- a purpose, named the same on every host"));
	ncfg_fix_name(name, !before.isEmpty(), QStringLiteral("zone"));
	form->addRow(QStringLiteral("name"), name);

	/* The zones there are, ticked rather than typed (word_checks.h); a zone
	 * the document names that this host does not know is kept as read. */
	QStringList known_zones = { QStringLiteral("internet") };
	{
		QList<ncfg_zone_row> rows;
		QString              ignored;
		if (connection && connection->zones(&rows, &ignored)) {
			for (const ncfg_zone_row &row : rows) {
				if (row.name != existing.name && !known_zones.contains(row.name)) {
					known_zones << row.name;
				}
			}
		}
	}
	reach = new ncfg_word_checks(known_zones, QStringLiteral("zone_reach"), this);
	reach->set_chosen(existing.reach);
	reach->setToolTip(QStringLiteral("the zones its traffic may reach"));
	form->addRow(QStringLiteral("reaches"), reach);

	hosts = new QLineEdit(existing.hosts.join(QStringLiteral(", ")), this);
	hosts->setObjectName(QStringLiteral("zone_hosts"));
	hosts->setPlaceholderText(QStringLiteral("192.168.1.20 -- hosts in it by address, wherever they are"));
	form->addRow(QStringLiteral("hosts"), hosts);
	clients = new QLineEdit(existing.clients.join(QStringLiteral(", ")), this);
	clients->setObjectName(QStringLiteral("zone_clients"));
	clients->setPlaceholderText(
	    QStringLiteral("02:aa:bb:cc:dd:01 -- devices in it by MAC, followed through their leases"));
	form->addRow(QStringLiteral("clients"), clients);

	/* A number and its unit, tc's words: 0 is no limit, so nothing is written. */
	client_limit = new QSpinBox(this);
	client_limit->setObjectName(QStringLiteral("zone_client_limit"));
	client_limit->setRange(0, 999999);
	client_limit->setSpecialValueText(QStringLiteral("no limit"));
	client_limit->setToolTip(QStringLiteral("each client, each way"));
	client_limit_unit = new qtkit_combo_box(this);
	client_limit_unit->setObjectName(QStringLiteral("zone_client_limit_unit"));
	for (const char *unit : { "bit", "kbit", "mbit", "gbit" }) {
		client_limit_unit->addItem(QString::fromLatin1(unit) + QStringLiteral("/s"),
		    QString::fromLatin1(unit));
	}
	client_limit_unit->setCurrentIndex(2);
	{
		static const QRegularExpression written(
		    QStringLiteral("^([0-9]+)(bit|kbit|mbit|gbit)?$"));
		const QRegularExpressionMatch found = written.match(existing.client_limit.trimmed());
		if (found.hasMatch()) {
			client_limit->setValue(found.captured(1).toInt());
			const QString unit =
			    found.captured(2).isEmpty() ? QStringLiteral("bit") : found.captured(2);
			client_limit_unit->setCurrentIndex(client_limit_unit->findData(unit));
		}
	}
	auto *limit_row = new QHBoxLayout();
	limit_row->addWidget(client_limit, 1);
	limit_row->addWidget(client_limit_unit);
	form->addRow(QStringLiteral("each client"), limit_row);
	/* In an area that scrolls, where a phone's keyboard leaves too little
	 * room for the form (10.1144). */
	auto *holder = new QWidget(this);
	holder->setLayout(form);
	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(QStringLiteral(
	                      "Saved on this host. A zone is the estate's: put the same drop-in "
	                      "on every host with `ncfg config put --at estate`."),
	    this);
	note->setObjectName(QStringLiteral("zone_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	QPushButton *save = buttons->addButton(QStringLiteral("Save"), QDialogButtonBox::AcceptRole);
	save->setObjectName(QStringLiteral("zone_save"));
	if (!before.isEmpty()) {
		QPushButton *drop = buttons->addButton(QStringLiteral("delete"),
		    QDialogButtonBox::DestructiveRole);
		drop->setObjectName(QStringLiteral("zone_remove"));
		connect(drop, &QPushButton::clicked, this, &ncfg_zone_dialog::remove);
	}
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save, &QPushButton::clicked, this, &ncfg_zone_dialog::submit);
	layout->addWidget(buttons);
	resize(480, 220);
}

void ncfg_zone_dialog::submit()
{
	ncfg_zone_row zone;
	zone.name = name->text().trimmed();
	zone.reach = reach->chosen();
	zone.client_limit = client_limit->value() == 0
	                        ? QString()
	                        : QString::number(client_limit->value()) +
	                              client_limit_unit->currentData().toString();
	zone.hosts = hosts->text().split(QRegularExpression(QStringLiteral("[,\\s]+")),
	    Qt::SkipEmptyParts);
	zone.clients = clients->text().split(QRegularExpression(QStringLiteral("[,\\s]+")),
	    Qt::SkipEmptyParts);

	/* The compiler's own alphabet for a zone's name, asked here so the
	 * sentence names the field rather than a file. */
	static const QRegularExpression plain(QStringLiteral("^[A-Za-z][A-Za-z0-9_-]*$"));
	if (!plain.match(zone.name).hasMatch()) {
		note->setText(QStringLiteral("a zone needs a name: a letter, then letters, digits, "
		                             "`-` or `_`"));
		return;
	}
	for (const QString &one : zone.reach) {
		if (!plain.match(one).hasMatch()) {
			note->setText(QStringLiteral("\"%1\" cannot name a zone").arg(one));
			return;
		}
	}
	static const QRegularExpression rate(QStringLiteral("^[0-9]+(bit|kbit|mbit|gbit)?$"));
	if (!zone.client_limit.isEmpty() && !rate.match(zone.client_limit).hasMatch()) {
		note->setText(QStringLiteral("\"%1\" is not a rate: a number and one of bit, kbit, "
		                             "mbit, gbit, as 5mbit")
		                  .arg(zone.client_limit));
		return;
	}

	QString error;
	if (!connection->config_put(QStringLiteral("zone-%1").arg(zone.name), ncfg_zone_block(zone),
	        true, &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("wrote zone-%1: netcfgd re-read its configuration. Run apply to "
	                         "make the machine match it, and put the same drop-in on the "
	                         "estate's other hosts.")
	              .arg(zone.name);
	accept();
}

void ncfg_zone_dialog::remove()
{
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"),
	    QStringLiteral("Delete the zone \"%1\"?\n\nA link still in it, or a zone that still "
	                   "reaches it, keeps the configuration from compiling, so netcfgd "
	                   "refuses the delete until nothing does.")
	        .arg(before),
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	QString error;
	if (!connection->config_delete(QStringLiteral("zone-%1").arg(before), &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("removed zone-%1: netcfgd re-read its configuration.").arg(before);
	accept();
}
