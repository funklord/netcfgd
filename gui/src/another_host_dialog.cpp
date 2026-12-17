/*
 * another_host_dialog.cpp -- the question described in another_host_dialog.h.
 */
#include "another_host_dialog.h"
#include "in_window.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGuiApplication>
#include <QInputMethod>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

namespace {
/* The item's data is the key; who they were there rides beside it. */
constexpr int principal_role = Qt::UserRole + 1;
constexpr int password_role = Qt::UserRole + 2;
} /* namespace */

ncfg_another_host_dialog::ncfg_another_host_dialog(QWidget *parent) : QDialog(parent)
{
	setWindowTitle(tr("Another host"));
	auto *layout = new QVBoxLayout(this);

	form = new QFormLayout();
	known = new qtkit_combo_box(this);
	known->setObjectName(QStringLiteral("visited"));
	known->addItem(tr("A new one, by its code"), QString());
	form->addRow(tr("machine"), known);
	code = new QLineEdit(this);
	code->setObjectName(QStringLiteral("code"));
	code->setPlaceholderText(tr("FZI1:... or FZL1:..."));
	form->addRow(tr("code"), code);
	name = new QLineEdit(this);
	name->setObjectName(QStringLiteral("login_name"));
	form->addRow(tr("name"), name);
	word = new QLineEdit(this);
	word->setObjectName(QStringLiteral("password"));
	word->setEchoMode(QLineEdit::Password);
	form->addRow(tr("password"), word);
	layout->addLayout(form);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
	go = buttons->button(QDialogButtonBox::Ok);
	/* Committed first: a phone's keyboard may hold the last of what was typed as
	 * a composition, which `text()` leaves out. */
	connect(buttons, &QDialogButtonBox::accepted, this, [this]() {
		QGuiApplication::inputMethod()->commit();
		accept();
	});
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	/* Right under the fields, with the sentence and the room to spare below, so
	 * that a thumb finds them above a phone's keyboard. */
	layout->addWidget(buttons);
	note = new QLabel(this);
	note->setWordWrap(true);
	layout->addWidget(note);
	layout->addStretch(1);

	connect(known, &QComboBox::currentIndexChanged, this, [this]() {
		name->setText(known->currentData(principal_role).toString());
		word->clear();
		sort_out();
	});
	for (QLineEdit *field : { code, name, word }) {
		connect(field, &QLineEdit::textChanged, this, &ncfg_another_host_dialog::sort_out);
	}
	code->setFocus();
	sort_out();
}

void ncfg_another_host_dialog::set_known(const QList<ncfg_visited_t> &machines)
{
	for (const ncfg_visited_t &machine : machines) {
		const QString key = QString::fromLatin1(machine.host);
		const QString called = QString::fromUtf8(machine.name);
		const bool    by_password = !ncfg_visited_by_key(&machine);
		QString       who = QString::fromUtf8(machine.principal);

		if (known->findData(key) >= 0) {
			continue;
		}
		if (who.startsWith(QLatin1String("login:"))) {
			who = who.mid(6);
		}
		const int at = known->count();

		known->addItem(called.isEmpty() ? QStringLiteral("%1 (%2)").arg(QString::fromUtf8(machine.where),
		                                                                key.left(8))
		                                : called, key);
		known->setItemData(at, by_password ? who : QString(), principal_role);
		known->setItemData(at, by_password, password_role);
	}
	sort_out();
}

void ncfg_another_host_dialog::set_code(const QString &text)
{
	code->setText(text);
	name->setFocus();
}

QString ncfg_another_host_dialog::where() const
{
	const QString key = known->currentData().toString();

	return key.isEmpty() ? code->text().simplified().remove(QLatin1Char(' ')) : key;
}

bool ncfg_another_host_dialog::visits() const
{
	return !known->currentData().toString().isEmpty() ||
	       where().startsWith(QLatin1String("FZL"), Qt::CaseInsensitive);
}

QString ncfg_another_host_dialog::login_name() const
{
	return visits() ? name->text().trimmed() : QString();
}

QString ncfg_another_host_dialog::password() const
{
	return login_name().isEmpty() ? QString() : word->text();
}

/* What is asked for follows what was given: a login's two fields are there for a
 * code that needs them, and the sentence says what pressing OK will do. */
void ncfg_another_host_dialog::sort_out()
{
	const bool fresh = known->currentData().toString().isEmpty();
	const bool login = visits() && (fresh || known->currentData(password_role).toBool());

	form->setRowVisible(known, known->count() > 1);
	form->setRowVisible(code, fresh);
	form->setRowVisible(name, login);
	form->setRowVisible(word, login);
	if (where().isEmpty()) {
		note->setText(tr("The code that machine's owner gave you, or the one `sudo ncfg pair` "
		                 "shows on a machine of your own."));
	} else if (!visits()) {
		note->setText(tr("You join the machines this code is from, and reach all of them from "
		                 "here on."));
	} else if (!login) {
		note->setText(tr("You log in to that machine by your own key, until this window closes."));
	} else {
		note->setText(tr("You log in to that machine, until this window closes. The name and the "
		                 "password are the ones its owner gave you."));
	}
	go->setEnabled(!where().isEmpty() && (login_name().isEmpty() || !word->text().isEmpty()));
}
