/*
 * let_in_dialog.cpp -- the dialog described in let_in_dialog.h.
 */
#include "let_in_dialog.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGuiApplication>
#include <QInputMethod>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

#include "ncfg_connection.h"

#include <qtkit/qtkit_secret.h>

namespace {
constexpr int look_ms = 500;
/* Past what the daemon gives it, so that its sentence is the one shown. */
constexpr int looks_max = 200;
} /* namespace */

ncfg_let_in_dialog::ncfg_let_in_dialog(ncfg_connection *connection, QWidget *parent)
    : QDialog(parent), connection(connection)
{
	setWindowTitle(tr("Let somebody in"));
	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();

	name = new QLineEdit(this);
	name->setObjectName(QStringLiteral("let_in_name"));
	name->setPlaceholderText(tr("a name they will log in by"));
	form->addRow(tr("name"), name);
	layout->addLayout(form);

	note = new QLabel(tr("They can see this machine's network from outside, and change nothing. "
	                     "It opens this machine's port for visitors where that is shut."), this);
	note->setObjectName(QStringLiteral("let_in_note"));
	note->setWordWrap(true);
	layout->addWidget(note);
	given = new QLabel(this);
	given->setObjectName(QStringLiteral("let_in_given"));
	given->setTextFormat(Qt::PlainText);
	given->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
	given->setWordWrap(true);
	given->hide();
	layout->addWidget(given);
	layout->addStretch(1);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	go = buttons->addButton(tr("&Let in"), QDialogButtonBox::ActionRole);
	go->setObjectName(QStringLiteral("let_in_go"));
	go->setDefault(true);
	go->setEnabled(false);
	copy = buttons->addButton(tr("&Copy"), QDialogButtonBox::ActionRole);
	copy->setObjectName(QStringLiteral("let_in_copy"));
	copy->hide();
	layout->addWidget(buttons);

	ask = new QTimer(this);
	ask->setInterval(look_ms);
	connect(ask, &QTimer::timeout, this, &ncfg_let_in_dialog::look);
	connect(name, &QLineEdit::textChanged, this,
	    [this](const QString &text) { go->setEnabled(!text.trimmed().isEmpty()); });
	connect(go, &QPushButton::clicked, this, &ncfg_let_in_dialog::begin);
	/* A password, given once: marked as a secret for a clipboard's history, and
	 * taken off the clipboard after half a minute (10.1125). Left there, it was
	 * in the next paste anywhere for as long as the session lasted. */
	connect(copy, &QPushButton::clicked, this, [this]() { qtkit_copy_secret(given->text()); });
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	name->setFocus();
}

void ncfg_let_in_dialog::begin()
{
	ncfg_let_in answer;
	QString     error;

	QGuiApplication::inputMethod()->commit();
	name->setEnabled(false);
	go->setEnabled(false);
	if (!connection->let_visitor_in(name->text().trimmed(), &answer, &error)) {
		stop(error);
		return;
	}
	note->setText(tr("making them a login, and opening the way for them"));
	looks = 0;
	ask->start();
}

void ncfg_let_in_dialog::stop(const QString &why)
{
	ask->stop();
	name->setEnabled(true);
	go->setEnabled(true);
	note->setText(why);
}

void ncfg_let_in_dialog::look()
{
	ncfg_let_in answer;
	QString     error;

	/* netcfgd may start over meanwhile, to serve the port: not an answer yet. */
	(void)connection->reopen_if_broken();
	if (!connection->let_visitor_in(QString(), &answer, &error)) {
		if (++looks >= looks_max || (!connection->is_broken() && !error.isEmpty())) {
			stop(error);
		}
		return;
	}
	if (!answer.done) {
		if (++looks >= looks_max) {
			stop(tr("netcfgd has not said what came of it"));
		}
		return;
	}
	if (!answer.why.isEmpty() && answer.password.isEmpty()) {
		stop(answer.why);
		return;
	}
	ask->stop();
	go->hide();
	QStringList lines;
	lines << tr("name: %1").arg(answer.name);
	if (!answer.password.isEmpty()) {
		lines << tr("password: %1").arg(answer.password);
	}
	if (!answer.code.isEmpty()) {
		lines << tr("code: %1").arg(answer.code);
	}
	given->setText(lines.join(QLatin1Char('\n')));
	given->show();
	copy->show();
	copy->setFocus();
	note->setText((answer.password.isEmpty()
	                   ? tr("Give them this, for \"Another host...\" in their own window.")
	                   : tr("Give them this, for \"Another host...\" in their own window. The "
	                        "password is not shown again.")) +
	    QLatin1Char(' ') + (answer.why.isEmpty() ? answer.note : answer.why));
	adjustSize();
}
