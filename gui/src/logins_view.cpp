/*
 * logins_view.cpp -- the logins described in logins_view.h.
 */
#include "logins_view.h"

#include "table_view.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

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
	if (!fresh) {
		password->setPlaceholderText(QStringLiteral("empty keeps the one there is"));
	}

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
	layout->addLayout(form);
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
	if (fresh && password->text().isEmpty()) {
		note->setText(QStringLiteral("a new login needs a password: without one nobody can use "
		                             "it"));
		return;
	}
	if (fresh || vlan->value() != before.vlan) {
		login.vlan = vlan->value();
		if (!connection->login_save(login, &error)) {
			note->setText(error);
			return;
		}
		done = QStringLiteral("%1 may log in").arg(login.name());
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

ncfg_logins_view::ncfg_logins_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection)
{
	table = new ncfg_table_view(QStringList() << QStringLiteral("who") << QStringLiteral("VLAN")
	                                          << QStringLiteral("other attributes"),
	    QStringLiteral("logins_note"), this);

	add_button = new QPushButton(QStringLiteral("add..."), this);
	change_button = new QPushButton(QStringLiteral("change..."), this);
	remove_button = new QPushButton(QStringLiteral("remove"), this);
	add_button->setObjectName(QStringLiteral("login_add"));
	change_button->setObjectName(QStringLiteral("login_change"));
	remove_button->setObjectName(QStringLiteral("login_remove"));
	table->add_control(add_button);
	table->add_control(change_button);
	table->add_control(remove_button);
	add_button->setEnabled(false);

	const auto selection = [this]() {
		const bool one = table->selected_row() >= 0 && table->selected_row() < shown.size();
		change_button->setEnabled(one);
		remove_button->setEnabled(one);
	};
	selection();
	connect(table, &ncfg_table_view::selection_changed, this, selection);
	connect(table, &ncfg_table_view::activated, this, &ncfg_logins_view::change_selected);
	connect(add_button, &QPushButton::clicked, this, &ncfg_logins_view::add);
	connect(change_button, &QPushButton::clicked, this, &ncfg_logins_view::change_selected);
	connect(remove_button, &QPushButton::clicked, this, &ncfg_logins_view::remove_selected);

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);
}

void ncfg_logins_view::refresh()
{
	QString error;

	const bool answered = connection->logins(&shown, &error);
	add_button->setEnabled(answered);
	if (!answered) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	QList<QStringList> rows;
	for (const ncfg_login_row &login : shown) {
		rows << (QStringList() << login.name()
		                       << (login.vlan ? QString::number(login.vlan) : QString())
		                       << login.others());
	}
	table->show_rows(rows);
	table->set_note(shown.isEmpty()
	        ? QStringLiteral("Nobody may log in yet. People added here log in to every access "
	                         "point of the estate whose security is \"with this estate's "
	                         "logins\", each with their own name and password.")
	        : QStringLiteral("In force on every host of the estate at once. Removing somebody "
	                         "refuses their next login, and ends the connection of a station still "
	                         "on an access point within the hour."));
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
	dialog.exec();
	/* Asked whatever was pressed: a save whose password was then refused has
	 * still kept the login. */
	if (!dialog.outcome().isEmpty()) {
		refresh();
		emit reported(dialog.outcome());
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
	if (box.exec() != QMessageBox::Yes) {
		return;
	}
	QString error;
	if (!connection->login_remove(login.principal, &error)) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	refresh();
	emit reported(QStringLiteral("%1 may no longer log in").arg(login.name()));
}
