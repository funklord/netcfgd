/*
 * campus_dialog.cpp -- the dialog described in campus_dialog.h.
 */
#include "campus_dialog.h"

#include "ncfg_connection.h"

#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

Q_LOGGING_CATEGORY(campus_log, "netcfgd.gui.campus", QtInfoMsg)

} /* namespace */

ncfg_campus_dialog::ncfg_campus_dialog(ncfg_connection *connection, const QByteArray &text,
    QWidget *parent)
    : QDialog(parent), connection(connection)
{
	char why[NCFG_ERROR_MAX] = "";

	usable = ncfg_eap_config_read(text.constData(), size_t(text.size()), &file, why, sizeof(why)) != 0;
	setObjectName(QStringLiteral("campus_dialog"));
	setWindowTitle(tr("Wifi of a university"));
	auto *layout = new QVBoxLayout(this);
	auto *heading = new QLabel(this);
	heading->setObjectName(QStringLiteral("campus_heading"));
	heading->setTextFormat(Qt::PlainText);
	heading->setWordWrap(true);
	heading->setMinimumWidth(fontMetrics().averageCharWidth() * 40);
	layout->addWidget(heading);
	if (usable) {
		const QString provider = QString::fromUtf8(file.provider);
		const QString helpdesk = QString::fromUtf8(file.helpdesk);

		heading->setText(provider.isEmpty()
		    ? tr("The network \"%1\". Sign in as you do there.").arg(network())
		    : tr("The network \"%1\", for %2. Sign in as you do there.").arg(network(), provider));
		auto *form = new QFormLayout();
		identity = new QLineEdit(QString::fromUtf8(file.username), this);
		identity->setObjectName(QStringLiteral("campus_identity"));
		identity->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
		if (file.realm[0]) {
			identity->setPlaceholderText(tr("you@%1").arg(QString::fromUtf8(file.realm)));
		}
		form->addRow(tr("user name"), identity);
		password = new QLineEdit(QString::fromUtf8(file.password), this);
		password->setObjectName(QStringLiteral("campus_password"));
		password->setEchoMode(QLineEdit::Password);
		form->addRow(tr("password"), password);
		layout->addLayout(form);
		if (!helpdesk.isEmpty()) {
			auto *help = new QLabel(tr("Help with it: %1").arg(helpdesk), this);
			help->setTextFormat(Qt::PlainText);
			help->setWordWrap(true);
			help->setTextInteractionFlags(Qt::TextSelectableByMouse);
			layout->addWidget(help);
		}
	} else {
		qCInfo(campus_log).noquote() << "a university's file was not taken:" << why;
		heading->setText(QString::fromUtf8(why));
	}
	said = new QLabel(this);
	said->setObjectName(QStringLiteral("campus_said"));
	said->setTextFormat(Qt::PlainText);
	said->setWordWrap(true);
	layout->addWidget(said);
	layout->addStretch(1);

	auto *row = new QHBoxLayout();
	auto *close_button = new QPushButton(usable ? tr("Cancel") : tr("Close"), this);
	/* On a phone the page's heading has the way out (in_window.cpp). */
	close_button->setProperty("ncfg_closes", true);
	join_button = new QPushButton(tr("Join"), this);
	join_button->setObjectName(QStringLiteral("campus_join"));
	join_button->setVisible(usable);
	join_button->setDefault(true);
	close_button->setAutoDefault(false);
	row->addStretch(1);
	row->addWidget(join_button);
	row->addWidget(close_button);
	layout->addLayout(row);
	connect(close_button, &QPushButton::clicked, this, &QDialog::reject);
	connect(join_button, &QPushButton::clicked, this, &ncfg_campus_dialog::join);
	if (usable) {
		connect(identity, &QLineEdit::textChanged, this, &ncfg_campus_dialog::look);
		connect(password, &QLineEdit::textChanged, this, &ncfg_campus_dialog::look);
		look();
	}
	resize(sizeHint());
}

ncfg_campus_dialog::~ncfg_campus_dialog()
{
	ncfg_eap_config_free(&file);
}

void ncfg_campus_dialog::look()
{
	join_button->setEnabled(!identity->text().trimmed().isEmpty() && !password->text().isEmpty());
	said->clear();
}

void ncfg_campus_dialog::join()
{
	char who[NCFG_EAP_CONFIG_TEXT_MAX * 2u];
	char why[NCFG_ERROR_MAX] = "";

	if (!ncfg_eap_config_identity(&file, identity->text().trimmed().toUtf8().constData(), who,
	        sizeof(who), why, sizeof(why))) {
		said->setText(QString::fromUtf8(why));
		return;
	}
	ncfg_connection::eap_request eap;
	QString                      error;
	eap.method = QString::fromLatin1(file.method);
	eap.identity = QString::fromUtf8(who);
	eap.anonymous_identity = QString::fromUtf8(file.anonymous_identity);
	eap.phase2 = QString::fromLatin1(file.phase2);
	eap.server_names = QString::fromLatin1(file.server_names);
	eap.ca_certificate = QString::fromLatin1(file.ca_pem);
	if (!connection->wifi_add(ssid_hex(), QString(), password->text(), QString(), false, &eap, &error)) {
		qCWarning(campus_log).noquote() << "the network" << network() << "was not added:" << error;
		said->setText(error);
		return;
	}
	accept();
}
