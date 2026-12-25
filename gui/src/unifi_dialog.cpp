/*
 * unifi_dialog.cpp -- the editors described in unifi_dialog.h.
 *
 * Saved as `conf.d/unifi-NAME.conf` on this host: the controller is set from
 * the host that holds its key (10.1114).
 */
#include "unifi_dialog.h"

#include "fixed_name.h"
#include "in_window.h"
#include "layout.h"
#include "switch_dialog.h"
#include "word_checks.h"

#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_fit.h>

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
#include <QTableWidget>
#include <QVBoxLayout>

namespace {

const QLoggingCategory &unifi_dialog_log()
{
	static const QLoggingCategory category("netcfgd.gui.unifi", QtInfoMsg);

	return category;
}

enum { VLAN_NAME, VLAN_ID, VLAN_ENABLED, VLAN_COLUMNS };
enum { POINT_SSID, POINT_SECURITY, POINT_VLAN, POINT_BANDS, POINT_COLUMNS };

struct written {
	bool    ok = false;
	QString error;
};

struct fingerprint {
	bool    ok = false;
	QString url;
	QString certificate;
	QString error;
};

QString shown(const QString &reference)
{
	return reference.startsWith(QStringLiteral("@secret:")) ? reference.mid(8) : reference;
}

QString as_reference(const QString &typed)
{
	const QString text = typed.trimmed();

	return text.isEmpty() || text.startsWith(QStringLiteral("@secret:"))
	           ? text
	           : QStringLiteral("@secret:") + text;
}

QString word_of(int choice)
{
	return choice ? QStringLiteral("true") : QStringLiteral("false");
}

/* A switch the controller keeps where the block leaves it. */
qtkit_combo_box *choice_box(QWidget *parent, const QString &object, int value)
{
	auto *box = new qtkit_combo_box(parent);
	box->setObjectName(object);
	box->addItem(QCoreApplication::translate("ncfg_unifi_dialog", "the controller's"), -1);
	box->addItem(QCoreApplication::translate("ncfg_unifi_dialog", "yes"), 1);
	box->addItem(QCoreApplication::translate("ncfg_unifi_dialog", "no"), 0);
	box->setCurrentIndex(qMax(0, box->findData(value)));
	return box;
}

QString security_text(const ncfg_unifi_access_point_row &point)
{
	if (point.security == QStringLiteral("psk")) {
		return point.proto.isEmpty() ? QStringLiteral("psk")
		                             : QStringLiteral("psk, %1").arg(point.proto);
	}
	return point.security;
}

} /* namespace */

QString ncfg_unifi_pin_text(const ncfg_unifi_row &controller)
{
	if (controller.certificate_matches == 1) {
		return QCoreApplication::translate("ncfg_unifi_view", "the one pinned");
	}
	if (controller.certificate_matches == 0) {
		return QCoreApplication::translate("ncfg_unifi_view", "NOT the one pinned: it shows %1")
		    .arg(controller.presented);
	}
	return QCoreApplication::translate("ncfg_unifi_view", "cannot say");
}

QString ncfg_unifi_block(const ncfg_unifi_row &controller)
{
	QString block = QStringLiteral("unifi %1 {\n\turl = %2\n\tapi_key = %3\n\tcertificate = %4\n")
	                    .arg(ncfg_config_quoted(controller.name), ncfg_config_quoted(controller.url),
	                         ncfg_config_quoted(controller.api_key),
	                         ncfg_config_quoted(controller.certificate));
	if (!controller.site.isEmpty() && controller.site != QStringLiteral("default")) {
		block += QStringLiteral("\tsite = %1\n").arg(ncfg_config_quoted(controller.site));
	}
	for (const ncfg_unifi_vlan_row &vlan : controller.vlans) {
		QString keys = QStringLiteral("id = %1").arg(vlan.id);
		if (vlan.enabled >= 0) {
			keys += QStringLiteral("; enabled = %1").arg(word_of(vlan.enabled));
		}
		block += QStringLiteral("\tvlan %1 { %2 }\n").arg(ncfg_config_quoted(vlan.name), keys);
	}
	for (const ncfg_unifi_access_point_row &point : controller.access_points) {
		block += QStringLiteral("\taccess_point %1 {\n").arg(ncfg_config_quoted(point.name));
		if (!point.vlan.isEmpty()) {
			block += QStringLiteral("\t\tvlan = %1\n").arg(ncfg_config_quoted(point.vlan));
		}
		if (!point.bands.isEmpty()) {
			QStringList quoted;
			for (const QString &band : point.bands) {
				quoted << ncfg_config_quoted(band);
			}
			block += QStringLiteral("\t\tbands = [%1]\n").arg(quoted.join(QStringLiteral(", ")));
		}
		const QList<QPair<const char *, int>> choices = {
			{ "enabled", point.enabled },       { "hidden", point.hidden },
			{ "fast_roaming", point.fast_roaming }, { "steering", point.steering },
			{ "isolate_stations", point.isolate_stations },
		};
		for (const auto &choice : choices) {
			if (choice.second >= 0) {
				block += QStringLiteral("\t\t%1 = %2\n")
				             .arg(QString::fromLatin1(choice.first), word_of(choice.second));
			}
		}
		if (point.security == QStringLiteral("psk")) {
			QString wifi = QStringLiteral("psk = %1").arg(ncfg_config_quoted(point.passphrase));
			if (!point.proto.isEmpty() && point.proto != QStringLiteral("wpa2+wpa3")) {
				wifi += QStringLiteral("; proto = %1").arg(ncfg_config_quoted(point.proto));
			}
			block += QStringLiteral("\t\twifi { %1 }\n").arg(wifi);
		} else if (point.security == QStringLiteral("owe")) {
			block += QStringLiteral("\t\twifi { owe = true }\n");
		} else {
			block += QStringLiteral("\t\twifi { open = true }\n");
		}
		block += QStringLiteral("\t}\n");
	}
	return block + QStringLiteral("}\n");
}

/* ------------------------------------------------------------------------ *
 * One access point
 * ------------------------------------------------------------------------ */

ncfg_unifi_access_point_dialog::ncfg_unifi_access_point_dialog(
    const ncfg_unifi_access_point_row &existing, const QStringList &vlans,
    const QStringList &secrets, QWidget *parent)
    : QDialog(parent), before(existing)
{
	setWindowTitle(before.name.isEmpty() ? tr("New WiFi network")
	                                     : tr("WiFi network %1").arg(before.name));
	auto *layout = new QVBoxLayout(this);
	auto *holder = new QWidget(this);
	auto *form = new QFormLayout(holder);

	ssid = new QLineEdit(before.name, holder);
	ssid->setObjectName(QStringLiteral("unifi_point_ssid"));
	ssid->setPlaceholderText(tr("Office -- the name it broadcasts"));
	ncfg_fix_name(ssid, !before.name.isEmpty(), tr("WiFi network"));
	form->addRow(tr("network name"), ssid);

	vlan = new qtkit_combo_box(holder);
	vlan->setObjectName(QStringLiteral("unifi_point_vlan"));
	vlan->addItem(tr("the native network"), QString());
	for (const QString &one : vlans) {
		vlan->addItem(one, one);
	}
	if (!before.vlan.isEmpty() && vlan->findData(before.vlan) < 0) {
		vlan->addItem(before.vlan, before.vlan);
	}
	vlan->setCurrentIndex(qMax(0, vlan->findData(before.vlan)));
	form->addRow(tr("on"), vlan);

	bands = new ncfg_word_checks({ QStringLiteral("2.4"), QStringLiteral("5"), QStringLiteral("6") },
	                             QStringLiteral("unifi_point_band"), holder);
	bands->set_chosen(before.bands);
	bands->setToolTip(tr("none ticked leaves the controller's bands"));
	form->addRow(tr("bands, GHz"), bands);

	security = new qtkit_combo_box(holder);
	security->setObjectName(QStringLiteral("unifi_point_security"));
	security->addItem(tr("a passphrase (psk)"), QStringLiteral("psk"));
	security->addItem(tr("open, encrypted (OWE)"), QStringLiteral("owe"));
	security->addItem(tr("open"), QStringLiteral("open"));
	security->setCurrentIndex(qMax(0, security->findData(before.security.isEmpty()
	                                                         ? QStringLiteral("psk")
	                                                         : before.security)));
	form->addRow(tr("security"), security);

	passphrase = new qtkit_choice_edit(secrets, holder);
	passphrase->setObjectName(QStringLiteral("unifi_point_passphrase"));
	passphrase->setText(shown(before.passphrase));
	passphrase->setPlaceholderText(tr("office-psk -- a stored secret's name"));
	form->addRow(tr("passphrase secret"), passphrase);

	proto = new qtkit_combo_box(holder);
	proto->setObjectName(QStringLiteral("unifi_point_proto"));
	/* WPA2 and WPA3 is what a block that names none gets, and is written as
	 * naming none: the model keeps no difference between the two. */
	proto->addItem(tr("WPA2 and WPA3 (the default)"), QString());
	for (const char *word : { "wpa2", "wpa3" }) {
		proto->addItem(QString::fromLatin1(word), QString::fromLatin1(word));
	}
	proto->setCurrentIndex(qMax(0, proto->findData(before.proto == QStringLiteral("wpa2+wpa3")
	                                                   ? QString() : before.proto)));
	form->addRow(tr("WPA"), proto);

	enabled = choice_box(holder, QStringLiteral("unifi_point_enabled"), before.enabled);
	form->addRow(tr("broadcasting"), enabled);
	hidden = choice_box(holder, QStringLiteral("unifi_point_hidden"), before.hidden);
	form->addRow(tr("hidden"), hidden);
	fast_roaming = choice_box(holder, QStringLiteral("unifi_point_fast_roaming"), before.fast_roaming);
	form->addRow(tr("fast roaming (802.11r)"), fast_roaming);
	steering = choice_box(holder, QStringLiteral("unifi_point_steering"), before.steering);
	form->addRow(tr("steering (802.11v)"), steering);
	isolate_stations = choice_box(holder, QStringLiteral("unifi_point_isolate"),
	                              before.isolate_stations);
	form->addRow(tr("stations kept apart"), isolate_stations);

	layout->addWidget(new qtkit_form_area(holder, this), 1);
	note = new QLabel(tr("Nothing is saved until the controller's dialog is."), this);
	note->setObjectName(QStringLiteral("unifi_point_note"));
	note->setWordWrap(true);
	layout->addWidget(note);
	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	QPushButton *ok = buttons->addButton(tr("OK"), QDialogButtonBox::AcceptRole);
	ok->setObjectName(QStringLiteral("unifi_point_ok"));
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(ok, &QPushButton::clicked, this, &ncfg_unifi_access_point_dialog::submit);
	layout->addWidget(buttons);
	ncfg_resize_to_screen(this);
}

bool ncfg_unifi_access_point_dialog::compose(ncfg_unifi_access_point_row *out, QString *why) const
{
	ncfg_unifi_access_point_row point = before;

	point.name = ssid->text();
	if (point.name.trimmed().isEmpty() || point.name.toUtf8().size() > 32) {
		*why = tr("a WiFi network needs a name of 1 to 32 bytes");
		return false;
	}
	point.vlan = vlan->currentData().toString();
	point.bands = bands->chosen();
	point.security = security->currentData().toString();
	point.passphrase = point.security == QStringLiteral("psk") ? as_reference(passphrase->text())
	                                                           : QString();
	point.proto = point.security == QStringLiteral("psk") ? proto->currentData().toString() : QString();
	if (point.security == QStringLiteral("psk") && point.passphrase.isEmpty()) {
		*why = tr("a network with a passphrase names the stored secret that holds it");
		return false;
	}
	point.enabled = enabled->currentData().toInt();
	point.hidden = hidden->currentData().toInt();
	point.fast_roaming = fast_roaming->currentData().toInt();
	point.steering = steering->currentData().toInt();
	point.isolate_stations = isolate_stations->currentData().toInt();
	*out = point;
	return true;
}

void ncfg_unifi_access_point_dialog::submit()
{
	QString why;

	if (!compose(&chosen, &why)) {
		note->setText(why);
		return;
	}
	accept();
}

/* ------------------------------------------------------------------------ *
 * The controller
 * ------------------------------------------------------------------------ */

ncfg_unifi_dialog::ncfg_unifi_dialog(ncfg_connection *connection, const ncfg_unifi_row &existing,
                                     const QStringList &secrets, QWidget *parent)
    : QDialog(parent), connection(connection), before(existing), secret_names(secrets),
      points(existing.access_points),
      write(connection, this, "unifi save", [this](const QString &said) {
	      if (!said.isEmpty()) {
		      note->setText(said);
		      return;
	      }
	      writing(false);
	      note->setText(tr("The connection to netcfgd was opened again before it answered: "
	                       "whether it was saved, the list says once it is read again."));
      }),
      asking(connection, this, "unifi fingerprint", [this](const QString &said) {
	      if (!said.isEmpty()) {
		      offer->setText(said);
		      return;
	      }
	      ask_button->setEnabled(true);
	      offer->setText(tr("The connection to netcfgd was opened again before it answered."));
      })
{
	setWindowTitle(before.name.isEmpty() ? tr("New UniFi controller")
	                                     : tr("UniFi controller %1").arg(before.name));
	auto *layout = new QVBoxLayout(this);
	auto *holder = new QWidget(this);
	auto *content = new QVBoxLayout(holder);
	auto *form = new QFormLayout();

	name = new QLineEdit(before.name, holder);
	name->setObjectName(QStringLiteral("unifi_name"));
	name->setPlaceholderText(tr("office -- what this host calls the controller"));
	ncfg_fix_name(name, !before.name.isEmpty(), tr("controller"));
	form->addRow(tr("name"), name);

	url = new QLineEdit(before.url, holder);
	url->setObjectName(QStringLiteral("unifi_url"));
	url->setPlaceholderText(tr("https://192.168.1.1 -- the console, no path"));
	form->addRow(tr("address"), url);

	api_key = new qtkit_choice_edit(secrets, holder);
	api_key->setObjectName(QStringLiteral("unifi_api_key"));
	api_key->setText(shown(before.api_key));
	api_key->setPlaceholderText(tr("unifi-key -- the stored secret holding its API key"));
	form->addRow(tr("API key secret"), api_key);

	site = new QLineEdit(before.site == QStringLiteral("default") ? QString() : before.site, holder);
	site->setObjectName(QStringLiteral("unifi_site"));
	site->setPlaceholderText(tr("blank for the default site"));
	form->addRow(tr("site"), site);

	certificate = new QLineEdit(before.certificate, holder);
	certificate->setObjectName(QStringLiteral("unifi_certificate"));
	certificate->setPlaceholderText(tr("sha256:... -- the controller's certificate"));
	ask_button = new QPushButton(tr("ask the controller"), holder);
	ask_button->setObjectName(QStringLiteral("unifi_ask_certificate"));
	ask_button->setToolTip(tr("The certificate the controller at the address shows to the host "
	                          "netcfgd runs on, as `ncfg unifi fingerprint` prints it"));
	auto *pin_row = new QHBoxLayout();
	pin_row->addWidget(certificate, 1);
	pin_row->addWidget(ask_button);
	form->addRow(tr("certificate"), pin_row);

	offer = new QLabel(holder);
	offer->setObjectName(QStringLiteral("unifi_offer"));
	offer->setWordWrap(true);
	offer->setTextInteractionFlags(Qt::TextSelectableByMouse);
	take_button = new QPushButton(tr("take this certificate"), holder);
	take_button->setObjectName(QStringLiteral("unifi_take_certificate"));
	take_button->setVisible(false);
	form->addRow(QString(), offer);
	form->addRow(QString(), take_button);
	/* A controller the daemon met with another certificate: offered, as an
	 * asked one is, and said for what it is. */
	if (before.certificate_matches == 0 && !before.presented.isEmpty()) {
		offered = before.presented;
		offer->setText(tr("The controller now presents %1, not the certificate this block pins. "
		                  "A new certificate, or another machine at that address: compare it "
		                  "with the one the controller's own pages show before taking it.")
		                   .arg(offered));
		take_button->setVisible(true);
	}
	content->addLayout(form);

	content->addWidget(new QLabel(tr("VLANs: UniFi networks this block sets"), holder));
	vlans = new QTableWidget(0, VLAN_COLUMNS, holder);
	vlans->setObjectName(QStringLiteral("unifi_vlans"));
	vlans->setHorizontalHeaderLabels({ tr("name"), tr("VLAN"), tr("enabled") });
	vlans->verticalHeader()->setVisible(false);
	vlans->horizontalHeader()->setStretchLastSection(true);
	content->addWidget(vlans);
	auto *vlan_row = new QHBoxLayout();
	auto *vlan_add = new QPushButton(tr("add VLAN"), holder);
	vlan_add->setObjectName(QStringLiteral("unifi_vlan_add"));
	auto *vlan_drop = new QPushButton(tr("remove VLAN"), holder);
	vlan_drop->setObjectName(QStringLiteral("unifi_vlan_drop"));
	vlan_row->addWidget(vlan_add);
	vlan_row->addWidget(vlan_drop);
	vlan_row->addStretch(1);
	content->addLayout(vlan_row);

	content->addWidget(new QLabel(tr("WiFi networks this block sets"), holder));
	access_points = new QTableWidget(0, POINT_COLUMNS, holder);
	access_points->setObjectName(QStringLiteral("unifi_access_points"));
	access_points->setHorizontalHeaderLabels(
	    { tr("network name"), tr("security"), tr("on"), tr("bands") });
	access_points->verticalHeader()->setVisible(false);
	access_points->horizontalHeader()->setStretchLastSection(true);
	access_points->setEditTriggers(QAbstractItemView::NoEditTriggers);
	access_points->setSelectionBehavior(QAbstractItemView::SelectRows);
	content->addWidget(access_points);
	auto *point_row = new QHBoxLayout();
	auto *point_add = new QPushButton(tr("add WiFi network..."), holder);
	point_add->setObjectName(QStringLiteral("unifi_point_add"));
	auto *point_edit = new QPushButton(tr("change..."), holder);
	point_edit->setObjectName(QStringLiteral("unifi_point_edit"));
	auto *point_drop = new QPushButton(tr("remove"), holder);
	point_drop->setObjectName(QStringLiteral("unifi_point_drop"));
	point_row->addWidget(point_add);
	point_row->addWidget(point_edit);
	point_row->addWidget(point_drop);
	point_row->addStretch(1);
	content->addLayout(point_row);
	content->addStretch(1);

	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(tr("Saved on this host, which holds the controller's key. Only what the "
	                     "block names is netcfgd's; the plan says what would change."),
	                  this);
	note->setObjectName(QStringLiteral("unifi_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	save_button = buttons->addButton(tr("Save"), QDialogButtonBox::AcceptRole);
	save_button->setObjectName(QStringLiteral("unifi_save"));
	if (!before.name.isEmpty()) {
		drop_button = buttons->addButton(tr("delete"), QDialogButtonBox::DestructiveRole);
		drop_button->setObjectName(QStringLiteral("unifi_remove"));
		connect(drop_button, &QPushButton::clicked, this, &ncfg_unifi_dialog::remove);
	}
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save_button, &QPushButton::clicked, this, &ncfg_unifi_dialog::submit);
	connect(ask_button, &QPushButton::clicked, this, &ncfg_unifi_dialog::ask_certificate);
	connect(take_button, &QPushButton::clicked, this, &ncfg_unifi_dialog::take_certificate);
	connect(vlan_add, &QPushButton::clicked, this, &ncfg_unifi_dialog::add_vlan);
	connect(vlan_drop, &QPushButton::clicked, this, &ncfg_unifi_dialog::drop_vlan);
	connect(point_add, &QPushButton::clicked, this, &ncfg_unifi_dialog::new_access_point);
	connect(point_edit, &QPushButton::clicked, this, &ncfg_unifi_dialog::edit_access_point);
	connect(point_drop, &QPushButton::clicked, this, &ncfg_unifi_dialog::drop_access_point);
	connect(access_points, &QTableWidget::doubleClicked, this, &ncfg_unifi_dialog::edit_access_point);
	layout->addWidget(buttons);

	for (const ncfg_unifi_vlan_row &vlan : before.vlans) {
		add_vlan_row(vlan);
	}
	show_access_points();
	ncfg_resize_to_screen(this);
}

void ncfg_unifi_dialog::add_vlan_row(const ncfg_unifi_vlan_row &vlan)
{
	const int row = vlans->rowCount();
	vlans->insertRow(row);
	vlans->setItem(row, VLAN_NAME, new QTableWidgetItem(vlan.name));
	vlans->setItem(row, VLAN_ID, new QTableWidgetItem(vlan.id > 0 ? QString::number(vlan.id)
	                                                              : QString()));
	vlans->setCellWidget(row, VLAN_ENABLED,
	                     choice_box(vlans, QStringLiteral("unifi_vlan_enabled_%1").arg(row),
	                                vlan.enabled));
}

void ncfg_unifi_dialog::add_vlan()
{
	add_vlan_row(ncfg_unifi_vlan_row());
	vlans->setCurrentCell(vlans->rowCount() - 1, VLAN_NAME);
	vlans->editItem(vlans->item(vlans->rowCount() - 1, VLAN_NAME));
}

void ncfg_unifi_dialog::drop_vlan()
{
	if (vlans->currentRow() >= 0) {
		vlans->removeRow(vlans->currentRow());
	}
}

QStringList ncfg_unifi_dialog::vlan_names() const
{
	QStringList names;

	for (int row = 0; row < vlans->rowCount(); row++) {
		if (vlans->item(row, VLAN_NAME) && !vlans->item(row, VLAN_NAME)->text().trimmed().isEmpty()) {
			names << vlans->item(row, VLAN_NAME)->text().trimmed();
		}
	}
	return names;
}

void ncfg_unifi_dialog::show_access_points()
{
	access_points->setRowCount(points.size());
	for (int row = 0; row < points.size(); row++) {
		const ncfg_unifi_access_point_row &point = points.at(row);
		access_points->setItem(row, POINT_SSID, new QTableWidgetItem(point.name));
		access_points->setItem(row, POINT_SECURITY, new QTableWidgetItem(security_text(point)));
		access_points->setItem(row, POINT_VLAN,
		                       new QTableWidgetItem(point.vlan.isEmpty() ? tr("native") : point.vlan));
		access_points->setItem(row, POINT_BANDS,
		                       new QTableWidgetItem(point.bands.isEmpty()
		                                                ? tr("the controller's")
		                                                : point.bands.join(QStringLiteral(", "))));
	}
}

void ncfg_unifi_dialog::add_access_point(const ncfg_unifi_access_point_row &point)
{
	for (int at = 0; at < points.size(); at++) {
		if (points.at(at).name == point.name) {
			points[at] = point;
			show_access_points();
			return;
		}
	}
	points << point;
	show_access_points();
}

void ncfg_unifi_dialog::new_access_point()
{
	ncfg_unifi_access_point_dialog dialog(ncfg_unifi_access_point_row(), vlan_names(), secret_names,
	                                      this);
	if (ncfg_exec(&dialog) == QDialog::Accepted) {
		add_access_point(dialog.result_point());
	}
}

void ncfg_unifi_dialog::edit_access_point()
{
	const int row = access_points->currentRow();
	if (row < 0 || row >= points.size()) {
		return;
	}
	ncfg_unifi_access_point_dialog dialog(points.at(row), vlan_names(), secret_names, this);
	if (ncfg_exec(&dialog) == QDialog::Accepted) {
		points[row] = dialog.result_point();
		show_access_points();
	}
}

void ncfg_unifi_dialog::drop_access_point()
{
	const int row = access_points->currentRow();
	if (row >= 0 && row < points.size()) {
		points.removeAt(row);
		show_access_points();
	}
}

void ncfg_unifi_dialog::ask_certificate()
{
	const QString address = url->text().trimmed();

	if (!address.startsWith(QStringLiteral("https://"))) {
		offer->setText(tr("The controller's address is https://HOST[:PORT]: give it first."));
		return;
	}
	ask_button->setEnabled(false);
	take_button->setVisible(false);
	offer->setText(tr("asking %1 from the host netcfgd runs on...").arg(address));
	qCInfo(unifi_dialog_log(), "the certificate of %s is asked of the daemon",
	       qUtf8Printable(address));
	asking.start<fingerprint>(QString(), [address](ncfg_connection &reader) {
		fingerprint got;
		got.url = address;
		got.ok = reader.unifi_fingerprint(address, &got.certificate, &got.error);
		return got;
	}, [this](const fingerprint &got) {
		ask_button->setEnabled(true);
		if (!got.ok) {
			qCInfo(unifi_dialog_log(), "no certificate was read from %s: %s",
			       qUtf8Printable(got.url), qUtf8Printable(got.error));
			offer->setText(tr("No certificate: %1").arg(got.error));
			return;
		}
		offered = got.certificate;
		const bool same = offered == certificate->text().trimmed();
		offer->setText(same ? tr("%1 presents %2, the certificate this block pins.")
		                          .arg(got.url, offered)
		                    : tr("%1 presented %2 to the host netcfgd runs on. Compare it with "
		                         "the certificate the controller's own pages show before taking "
		                         "it: a machine in between would show its own.")
		                          .arg(got.url, offered));
		take_button->setVisible(!same);
	});
}

void ncfg_unifi_dialog::take_certificate()
{
	if (offered.isEmpty()) {
		return;
	}
	qCInfo(unifi_dialog_log(), "the certificate %s was taken into the form", qUtf8Printable(offered));
	certificate->setText(offered);
	take_button->setVisible(false);
	offer->setText(tr("Taken. Nothing is saved until Save is."));
}

bool ncfg_unifi_dialog::compose(ncfg_unifi_row *out, QString *why) const
{
	static const QRegularExpression plain(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.-]*$"));
	static const QRegularExpression pin(QStringLiteral("^sha256:[0-9a-f:]{64,95}$"),
	                                    QRegularExpression::CaseInsensitiveOption);
	ncfg_unifi_row                  controller = before;

	controller.name = name->text().trimmed();
	controller.url = url->text().trimmed();
	controller.api_key = as_reference(api_key->text());
	controller.site = site->text().trimmed();
	controller.certificate = certificate->text().trimmed();
	if (!plain.match(controller.name).hasMatch()) {
		*why = tr("a controller needs a name: letters, digits, `.`, `-` or `_`");
		return false;
	}
	if (!controller.url.startsWith(QStringLiteral("https://")) ||
	    controller.url.indexOf(QLatin1Char('/'), 8) >= 0 || controller.url.size() <= 8) {
		*why = tr("a controller's address is https://HOST[:PORT], with no path");
		return false;
	}
	if (controller.api_key.isEmpty()) {
		*why = tr("a controller needs the stored secret that holds its API key");
		return false;
	}
	if (!pin.match(controller.certificate).hasMatch()) {
		*why = tr("a controller is recognised by its certificate, sha256: and 64 hex digits; ask "
		          "the controller for it, and compare it with its own pages");
		return false;
	}
	controller.vlans.clear();
	for (int row = 0; row < vlans->rowCount(); row++) {
		ncfg_unifi_vlan_row vlan;
		bool                ok = false;
		vlan.name = vlans->item(row, VLAN_NAME) ? vlans->item(row, VLAN_NAME)->text().trimmed() : QString();
		const QString id = vlans->item(row, VLAN_ID) ? vlans->item(row, VLAN_ID)->text().trimmed() : QString();
		vlan.id = id.toInt(&ok);
		if (vlan.name.isEmpty()) {
			*why = tr("a VLAN needs a name: it is the UniFi network's");
			return false;
		}
		if (!ok || vlan.id < 2 || vlan.id > 4009) {
			*why = tr("VLAN %1's \"%2\" is not one a UniFi network can be: 2 to 4009")
			           .arg(vlan.name, id);
			return false;
		}
		auto *box = qobject_cast<qtkit_combo_box *>(vlans->cellWidget(row, VLAN_ENABLED));
		vlan.enabled = box ? box->currentData().toInt() : -1;
		controller.vlans << vlan;
	}
	const QStringList names = vlan_names();
	controller.access_points = points;
	for (const ncfg_unifi_access_point_row &point : points) {
		if (!point.vlan.isEmpty() && !names.contains(point.vlan)) {
			*why = tr("%1 is on VLAN %2, which this block no longer sets").arg(point.name, point.vlan);
			return false;
		}
	}
	*out = controller;
	return true;
}

void ncfg_unifi_dialog::writing(bool busy)
{
	save_button->setEnabled(!busy);
	if (drop_button) {
		drop_button->setEnabled(!busy);
	}
}

void ncfg_unifi_dialog::send(const QString &drop_in, const QString &text, bool deleting)
{
	const bool replace = !before.name.isEmpty();

	writing(true);
	note->setText(deleting ? tr("deleting...") : tr("saving..."));
	qCInfo(unifi_dialog_log(), "unifi: %s %s", deleting ? "deleting" : "writing",
	       qUtf8Printable(drop_in));
	write.start<written>(QString(), [drop_in, text, replace, deleting](ncfg_connection &writer) {
		written got;
		got.ok = deleting ? writer.config_delete(drop_in, &got.error)
		                  : writer.config_put(drop_in, text, replace, &got.error);
		return got;
	}, [this, drop_in, deleting](const written &got) {
		writing(false);
		if (!got.ok) {
			qCInfo(unifi_dialog_log(), "unifi: %s was refused: %s", qUtf8Printable(drop_in),
			       qUtf8Printable(got.error));
			note->setText(got.error);
			return;
		}
		summary = deleting ? tr("removed %1: netcfgd re-read its configuration. What netcfgd "
		                        "made on the controller stays there.")
		                         .arg(drop_in)
		                   : tr("wrote %1: netcfgd re-read its configuration. The plan says "
		                        "what would change on the controller; apply changes it.")
		                         .arg(drop_in);
		accept();
	});
}

void ncfg_unifi_dialog::submit()
{
	ncfg_unifi_row controller;
	QString        why;

	if (write.reading()) {
		return;
	}
	if (!compose(&controller, &why)) {
		note->setText(why);
		return;
	}
	send(QStringLiteral("unifi-%1").arg(controller.name), ncfg_unifi_block(controller), false);
}

void ncfg_unifi_dialog::remove()
{
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"),
	                tr("Delete the controller \"%1\" from this host's configuration?\n\nWhat "
	                   "netcfgd made on the controller stays there: with no block naming the "
	                   "controller, nothing takes it away.")
	                    .arg(before.name),
	                QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (write.reading() || ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	send(QStringLiteral("unifi-%1").arg(before.name), QString(), true);
}
