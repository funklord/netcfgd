/*
 * tunnel_device_dialog.cpp -- the dialog described in tunnel_device_dialog.h.
 */
#include "tunnel_device_dialog.h"

#include "ncfg_connection.h"

#include <gui/qr_view.h>
#include <qtkit/qtkit_fit.h>
extern "C" {
#include "ncfg_wgadd.h"
}

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

Q_LOGGING_CATEGORY(ncfg_tunnel_log, "netcfgd.gui.tunnel", QtInfoMsg)

/* The least the code is drawn. */
static const int code_side = 300;

ncfg_tunnel_device_dialog::ncfg_tunnel_device_dialog(ncfg_connection *connection,
                                                     const QString &tunnel, QWidget *parent)
    : QDialog(parent), connection(connection), tunnel(tunnel)
{
	auto *layout = new QVBoxLayout(this);

	setWindowTitle(tr("Add a device to %1").arg(tunnel));
	/* In an area that scrolls: with a finger's sizes (10.1149) its fields do not
	 * fit what a phone's keyboard leaves of the page (10.1144). */
	auto *holder = new QWidget(this);
	auto *form = new QFormLayout(holder);
	form->setContentsMargins(0, 0, 0, 0);
	name = new QLineEdit(this);
	name->setObjectName(QStringLiteral("tunnel_device_name"));
	name->setPlaceholderText(tr("a phone, a laptop: whatever you call it"));
	form->addRow(tr("name"), name);
	endpoint = new QLineEdit(connection->outside_address(), this);
	endpoint->setObjectName(QStringLiteral("tunnel_device_endpoint"));
	endpoint->setPlaceholderText(tr("a name or an address, such as home.example.org"));
	form->addRow(tr("reached from outside at"), endpoint);
	everything = new QCheckBox(tr("send everything it does through here"), this);
	everything->setObjectName(QStringLiteral("tunnel_device_everything"));
	everything->setToolTip(tr("Otherwise only what is for the tunnel's own network goes through it. "
	                          "This machine then has to forward it and translate its address."));
	form->addRow(QString(), everything);
	dns = new QLineEdit(this);
	dns->setObjectName(QStringLiteral("tunnel_device_dns"));
	dns->setPlaceholderText(tr("its own, unless you give an address"));
	form->addRow(tr("name servers"), dns);
	asking = new qtkit_form_area(holder, this);
	layout->addWidget(asking, 1);

	view = new fzn_qr_view(this);
	view->setObjectName(QStringLiteral("tunnel_device_code"));
	view->setAccessibleName(tr("The device's file as a code"));
	view->setVisible(false);
	layout->addWidget(view, 1);
	file = new QPlainTextEdit(this);
	file->setObjectName(QStringLiteral("tunnel_device_file"));
	file->setReadOnly(true);
	file->setVisible(false);
	layout->addWidget(file);
	note = new QLabel(this);
	note->setObjectName(QStringLiteral("tunnel_device_note"));
	note->setTextFormat(Qt::PlainText);
	note->setWordWrap(true);
	note->setText(tr("Behind a home router, that is the router's address, with the tunnel's port "
	                 "forwarded to this machine."));
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	add_button = buttons->addButton(tr("Add"), QDialogButtonBox::ActionRole);
	add_button->setObjectName(QStringLiteral("tunnel_device_add"));
	add_button->setEnabled(false);
	add_button->setDefault(true);
	const auto ready = [this]() {
		add_button->setEnabled(!name->text().trimmed().isEmpty() &&
		                       !endpoint->text().trimmed().isEmpty());
	};
	connect(name, &QLineEdit::textChanged, this, ready);
	connect(endpoint, &QLineEdit::textChanged, this, ready);
	connect(add_button, &QPushButton::clicked, this, &ncfg_tunnel_device_dialog::add);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	layout->addWidget(buttons);
}

ncfg_tunnel_device_dialog::~ncfg_tunnel_device_dialog()
{
	/* The widgets would hold it until their memory is used again. */
	file->clear();
}

void ncfg_tunnel_device_dialog::add()
{
	const QString called = name->text().trimmed();
	QString       config;
	QString       addresses;
	QString       error;

	unsigned char secret[NCFG_WGADD_KEY];
	unsigned char open_key[NCFG_WGADD_KEY];
	if (!ncfg_wgadd_key(secret, open_key)) {
		note->setText(tr("There were no random bytes to make a key of."));
		return;
	}
	const bool ok = connection->add_tunnel_device(tunnel, called, secret, open_key,
	    endpoint->text().trimmed(), dns->text().trimmed(), everything->isChecked(), &config,
	    &addresses, &error);
	ncfg_wgadd_wipe(secret, sizeof(secret));
	if (!ok) {
		note->setText(error);
		return;
	}
	written = true;
	qCInfo(ncfg_tunnel_log, "added a device to %s, and drew its file", qPrintable(tunnel));
	asking->setVisible(false);
	add_button->setVisible(false);
	view->show_text(config, FZN_QR_LEVEL_M);
	if (view->has_code()) {
		const int across = view->modules_across() + 2 * (int)FZN_QR_QUIET;
		const int side = across * qMax(3, code_side / across);

		view->setMinimumSize(side, side);
		view->setVisible(true);
	}
	file->setPlainText(config);
	file->setVisible(true);
	config.fill(QChar(0));
	note->setText(tr("\"%1\" is %2, once you apply. Scan this with its WireGuard app, or copy the "
	                 "text. It is shown only now: it holds the key that lets the device in, and "
	                 "that is kept nowhere here.").arg(called, addresses));
}
