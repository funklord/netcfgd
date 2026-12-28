/*
 * logins_view.cpp -- the logins described in logins_view.h.
 */
#include "logins_view.h"

#include "in_window.h"
#include "table_view.h"

#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

#include <qtkit/qtkit_fit.h>

ncfg_login_dialog::ncfg_login_dialog(ncfg_connection *connection, const ncfg_login_row &login,
    const QStringList &taken, QWidget *parent)
    : QDialog(parent), connection(connection), before(login), taken(taken)
{
	const bool fresh = login.principal.isEmpty();
	setWindowTitle(fresh ? QStringLiteral("New login")
	                     : QStringLiteral("Login of %1").arg(login.name()));

	name = new QLineEdit(login.name(), this);
	name->setObjectName(QStringLiteral("login_name"));
	name->setEnabled(fresh);
	name->setPlaceholderText(QStringLiteral("alice"));

	vlan = new QSpinBox(this);
	vlan->setObjectName(QStringLiteral("login_vlan"));
	vlan->setRange(0, 4094);
	vlan->setSpecialValueText(QStringLiteral("none -- the access point's own network"));
	vlan->setValue(login.vlan);

	password = new QLineEdit(this);
	password->setObjectName(QStringLiteral("login_password"));
	password->setEchoMode(QLineEdit::Password);
	password->setPlaceholderText(fresh
	        ? QStringLiteral("empty for somebody who logs in by certificate only")
	        : QStringLiteral("empty keeps the one there is"));

	auto *form = new QFormLayout;
	form->addRow(QStringLiteral("name"), name);
	form->addRow(QStringLiteral("VLAN"), vlan);
	form->addRow(QStringLiteral("password"), password);

	note = new QLabel(this);
	note->setObjectName(QStringLiteral("login_note"));
	note->setWordWrap(true);
	note->setTextFormat(Qt::PlainText);
	note->setText(QStringLiteral("In force on every host of the estate as soon as it is saved. "
	                             "A VLAN reaches a network only where the access point's `login` "
	                             "block gives it a bridge."));

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this);
	connect(buttons, &QDialogButtonBox::accepted, this, &ncfg_login_dialog::submit);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

	auto *layout = new QVBoxLayout(this);
	/* In an area that scrolls: with a finger's sizes (10.1149) its fields no
	 * longer fit what a phone's keyboard leaves of the page (10.1144). */
	auto *holder = new QWidget(this);
	holder->setLayout(form);
	layout->addWidget(new qtkit_form_area(holder, this), 1);
	layout->addWidget(note);
	layout->addWidget(buttons);
}

QString ncfg_login_dialog::outcome() const
{
	return done;
}

void ncfg_login_dialog::submit()
{
	ncfg_login_row login = before;
	const bool     fresh = before.principal.isEmpty();
	QString        error;

	if (fresh && !ncfg_login_row::principal_for(name->text().trimmed(), &login.principal)) {
		note->setText(QStringLiteral("a login needs a name, at most 96 bytes of it"));
		return;
	}
	/* Saving over one would take its VLAN away without showing it. */
	if (fresh && taken.contains(login.principal)) {
		note->setText(QStringLiteral("%1 has a login already: change that one")
		                  .arg(login.name()));
		return;
	}
	if (fresh || vlan->value() != before.vlan) {
		login.vlan = vlan->value();
		if (!connection->login_save(login, &error)) {
			note->setText(error);
			return;
		}
		done = fresh ? QStringLiteral("%1 may log in, once a device of theirs has a "
		                              "certificate here or they have a password")
		                   .arg(login.name())
		             : QStringLiteral("%1 may log in").arg(login.name());
		/* Kept now, so a second press changes it rather than adding it. */
		before = login;
		name->setEnabled(false);
	}
	if (!password->text().isEmpty()) {
		if (!connection->login_password(login.principal, password->text(), &error)) {
			note->setText(fresh ? QStringLiteral("%1 is kept, but with no password yet: %2")
			                          .arg(login.name(), error)
			                    : error);
			return;
		}
		password->clear();
		done = QStringLiteral("%1 may log in, with a new password").arg(login.name());
	}
	accept();
}

ncfg_login_devices_dialog::ncfg_login_devices_dialog(ncfg_connection *connection,
    const ncfg_login_row &login, QWidget *parent)
    : QDialog(parent), connection(connection), login(login)
{
	setWindowTitle(QStringLiteral("Devices of %1").arg(login.name()));
	table = new ncfg_table_view(QStringList() << QStringLiteral("device")
	                                          << QStringLiteral("certificate (SHA-256)"),
	    QStringLiteral("devices_note"), this);
	remove_button = new QPushButton(QStringLiteral("remove"), this);
	remove_button->setObjectName(QStringLiteral("device_remove"));
	remove_button->setEnabled(false);
	table->add_control(remove_button);

	file = new QLineEdit(this);
	file->setObjectName(QStringLiteral("device_file"));
	file->setPlaceholderText(QStringLiteral("the device's certificate, not its key"));
	auto *choose = new QPushButton(QStringLiteral("choose..."), this);
	auto *file_row = new QHBoxLayout;
	file_row->addWidget(file, 1);
	file_row->addWidget(choose);

	label = new QLineEdit(this);
	label->setObjectName(QStringLiteral("device_label"));
	label->setPlaceholderText(QStringLiteral("phone"));
	auto *add = new QPushButton(QStringLiteral("add"), this);
	add->setObjectName(QStringLiteral("device_add"));
	auto *label_row = new QHBoxLayout;
	label_row->addWidget(label, 1);
	label_row->addWidget(add);

	auto *form = new QFormLayout;
	form->addRow(QStringLiteral("certificate"), file_row);
	form->addRow(QStringLiteral("device"), label_row);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	/* Enter in a field adds, rather than closing over what was typed. */
	buttons->button(QDialogButtonBox::Close)->setAutoDefault(false);
	choose->setAutoDefault(false);
	remove_button->setAutoDefault(false);
	add->setDefault(true);

	connect(table, &ncfg_table_view::selection_changed, this, [this]() {
		remove_button->setEnabled(table->selected_row() >= 0 &&
		    table->selected_row() < shown.size());
	});
	connect(remove_button, &QPushButton::clicked, this,
	    &ncfg_login_devices_dialog::remove_selected);
	connect(choose, &QPushButton::clicked, this, &ncfg_login_devices_dialog::choose_file);
	connect(add, &QPushButton::clicked, this, &ncfg_login_devices_dialog::add_device);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

	auto *layout = new QVBoxLayout(this);
	layout->addWidget(table);
	layout->addLayout(form);
	layout->addWidget(buttons);
	resize(620, 320);
	refresh();
}

QString ncfg_login_devices_dialog::outcome() const
{
	return done;
}

void ncfg_login_devices_dialog::refresh()
{
	QList<ncfg_login_device_row> all;
	QList<QStringList>           rows;
	QString                      error;

	shown.clear();
	if (!connection->login_devices(&all, &error)) {
		table->show_error(error);
		return;
	}
	for (const ncfg_login_device_row &one : all) {
		if (one.principal == login.principal) {
			shown << one;
			rows << (QStringList() << one.label << one.print);
		}
	}
	table->show_rows(rows);
	table->set_note(shown.isEmpty()
	        ? QStringLiteral("No device of %1's logs in by certificate. One added here logs in "
	                         "with no password, at an access point that names who signs the "
	                         "devices' certificates.").arg(login.name())
	        : QStringLiteral("Each logs in with no password. One that is lost is removed here: "
	                         "it is put off within seconds and refused after, and the "
	                         "others are not touched."));
}

void ncfg_login_devices_dialog::choose_file()
{
	const QString chosen = QFileDialog::getOpenFileName(this,
	    QStringLiteral("The device's certificate"), QFileInfo(file->text()).absolutePath(),
	    QStringLiteral("Certificates (*.pem *.crt *.cer *.der);;All files (*)"));
	if (!chosen.isEmpty()) {
		file->setText(chosen);
	}
}

void ncfg_login_devices_dialog::add_device()
{
	QString error;

	if (file->text().trimmed().isEmpty()) {
		table->set_note(QStringLiteral("choose the file the device's certificate is in"));
		return;
	}
	if (!connection->login_device_add(login.principal, file->text().trimmed(),
	        label->text().trimmed(), &error)) {
		table->set_note(error);
		return;
	}
	done = label->text().trimmed().isEmpty()
	    ? QStringLiteral("a device of %1's logs in by certificate").arg(login.name())
	    : QStringLiteral("%1 logs in as %2, by certificate")
	          .arg(label->text().trimmed(), login.name());
	file->clear();
	label->clear();
	refresh();
}

void ncfg_login_devices_dialog::remove_selected()
{
	const int row = table->selected_row();
	QString   error;

	if (row < 0 || row >= shown.size()) {
		return;
	}
	const ncfg_login_device_row one = shown.at(row);
	const QString what = one.label.isEmpty() ? one.print.left(16) : one.label;
	QMessageBox box(QMessageBox::Warning, QStringLiteral("netcfgd"),
	    QStringLiteral("Remove \"%1\" from %2's devices?\n\nIt can no longer log in by its "
	                   "certificate.").arg(what, login.name()),
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setTextFormat(Qt::PlainText);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	if (!connection->login_device_remove(one.print, &error)) {
		table->set_note(error);
		return;
	}
	done = QStringLiteral("%1 no longer logs in by certificate").arg(what);
	refresh();
}

ncfg_logins_view::ncfg_logins_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "logins", [this](const QString &said) { emit reported(said); })
{
	table = new ncfg_table_view(QStringList() << QStringLiteral("who") << QStringLiteral("VLAN")
	                                          << QStringLiteral("certificates")
	                                          << QStringLiteral("other attributes"),
	    QStringLiteral("logins_note"), this);

	add_button = new QPushButton(QStringLiteral("add..."), this);
	change_button = new QPushButton(QStringLiteral("change..."), this);
	devices_button = new QPushButton(QStringLiteral("devices..."), this);
	remove_button = new QPushButton(QStringLiteral("remove"), this);
	devices_button->setObjectName(QStringLiteral("login_devices"));
	add_button->setObjectName(QStringLiteral("login_add"));
	change_button->setObjectName(QStringLiteral("login_change"));
	remove_button->setObjectName(QStringLiteral("login_remove"));
	table->add_control(add_button);
	table->add_control(change_button);
	table->add_control(devices_button);
	table->add_control(remove_button);
	add_button->setEnabled(false);

	const auto selection = [this]() {
		const bool one = table->selected_row() >= 0 && table->selected_row() < shown.size();
		change_button->setEnabled(one);
		devices_button->setEnabled(one);
		remove_button->setEnabled(one);
	};
	selection();
	connect(table, &ncfg_table_view::selection_changed, this, selection);
	connect(table, &ncfg_table_view::activated, this, &ncfg_logins_view::change_selected);
	connect(add_button, &QPushButton::clicked, this, &ncfg_logins_view::add);
	connect(change_button, &QPushButton::clicked, this, &ncfg_logins_view::change_selected);
	connect(devices_button, &QPushButton::clicked, this, &ncfg_logins_view::devices_selected);
	connect(remove_button, &QPushButton::clicked, this, &ncfg_logins_view::remove_selected);

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);
}

namespace {

/* What the logins tab read, off the window's thread (10.1110). */
struct logins_read {
	bool                         answered = false;
	QString                      error;
	QList<ncfg_login_row>        shown;
	QList<ncfg_login_device_row> devices;
	bool                         askable = true;
};

} /* namespace */

void ncfg_logins_view::refresh()
{
	read.start<logins_read>(QString(), [](ncfg_connection &reader) {
		logins_read got;

		got.answered = reader.logins(&got.shown, &got.error) &&
		               reader.login_devices(&got.devices, &got.error);
		/* Whether a host that may check a password answers: an ask of the
		 * estate, so it goes with the rest. */
		if (got.answered) {
			got.askable = reader.login_password_askable();
		}
		return got;
	}, [this](const logins_read &got) {
		shown = got.shown;
		show_logins(got.answered, got.error, got.devices, got.askable);
		if (!said_after_read.isEmpty()) {
			emit reported(said_after_read);
			said_after_read.clear();
		}
	});
}

void ncfg_logins_view::refresh_saying(const QString &said)
{
	said_after_read = said;
	emit reported(said);
	refresh();
}

void ncfg_logins_view::show_logins(bool answered, const QString &error,
                                   const QList<ncfg_login_device_row> &devices, bool askable)
{
	add_button->setEnabled(answered);
	if (!answered) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	QList<QStringList> rows;
	for (const ncfg_login_row &login : shown) {
		int held = 0;
		for (const ncfg_login_device_row &one : devices) {
			held += one.principal == login.principal;
		}
		rows << (QStringList() << login.name()
		                       << (login.vlan ? QString::number(login.vlan) : QString())
		                       << (held ? QString::number(held) : QString())
		                       << login.others());
	}
	table->show_rows(rows);
	table->set_note(!askable
	        ? QStringLiteral("No host that may check a password answers this machine, so nobody "
	                         "can log in by one at its access points now. Certificates still "
	                         "work. `ncfg login authority list` says which hosts there are.")
	        : shown.isEmpty()
	        ? QStringLiteral("Nobody may log in yet. People added here log in to every access "
	                         "point of the estate whose security is \"with this estate's "
	                         "logins\", each with their own name and password, or by "
	                         "a device's certificate.")
	        : QStringLiteral("In force on every host of the estate at once. Removing somebody "
	                         "refuses their next login, and ends the connection of a station still "
	                         "on an access point within seconds of its hearing."));
	emit reported(shown.size() == 1 ? QStringLiteral("one login")
	                                : QStringLiteral("%1 logins").arg(shown.size()));
}

void ncfg_logins_view::edit(const ncfg_login_row &login)
{
	QStringList taken;
	for (const ncfg_login_row &one : shown) {
		taken << one.principal;
	}
	ncfg_login_dialog dialog(connection, login, taken, this);
	ncfg_exec(&dialog);
	/* Asked whatever was pressed: a save whose password was then refused has
	 * still kept the login. */
	if (!dialog.outcome().isEmpty()) {
		refresh_saying(dialog.outcome());
	}
}

void ncfg_logins_view::add()
{
	edit(ncfg_login_row());
}

void ncfg_logins_view::change_selected()
{
	const int row = table->selected_row();
	if (row >= 0 && row < shown.size()) {
		edit(shown.at(row));
	}
}

void ncfg_logins_view::devices_selected()
{
	const int row = table->selected_row();
	if (row < 0 || row >= shown.size()) {
		return;
	}
	ncfg_login_devices_dialog dialog(connection, shown.at(row), this);
	ncfg_exec(&dialog);
	if (!dialog.outcome().isEmpty()) {
		refresh_saying(dialog.outcome());
	}
}

void ncfg_logins_view::remove_selected()
{
	const int row = table->selected_row();
	if (row < 0 || row >= shown.size()) {
		return;
	}
	const ncfg_login_row login = shown.at(row);
	QMessageBox box(QMessageBox::Warning, QStringLiteral("netcfgd"),
	    QStringLiteral("Remove the login of \"%1\"?\n\nThey can no longer log in to any network "
	                   "of this estate. Their password and certificates go too, unless they "
	                   "log in to something else.").arg(login.name()),
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setTextFormat(Qt::PlainText);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	QString error;
	if (!connection->login_remove(login.principal, &error)) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	refresh_saying(QStringLiteral("%1 may no longer log in").arg(login.name()));
}
