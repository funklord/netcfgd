/*
 * wifi_code_dialog.cpp -- the dialog described in wifi_code_dialog.h.
 */
#include "wifi_code_dialog.h"

#include "in_window.h"
#include "ncfg_connection.h"

#include <gui/qr_view.h>
extern "C" {
#include "ncfg_wifi_code.h"
}

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLoggingCategory>
#include <QVBoxLayout>

#include <cstring>

Q_LOGGING_CATEGORY(ncfg_wifi_code_log, "netcfgd.gui.wifi_code", QtInfoMsg)

/* The least a code is drawn, where one of few modules would be a stamp. */
static const int code_side = 260;

bool ncfg_network_code(ncfg_connection *connection, const ncfg_shared_network &network,
                     const QString &reference, QString *code, QString *error)
{
	static const QString store = QStringLiteral("@secret:");
	ncfg_wifi_code_t     from;
	char                 text[NCFG_WIFI_CODE_MAX];
	char                 why[NCFG_ERROR_MAX] = "";
	const QByteArray     ssid = QByteArray::fromHex(network.ssid.toLatin1());

	memset(&from, 0, sizeof(from));
	if (!reference.isEmpty()) {
		const QString name = reference.startsWith(store) ? reference.mid(store.size()) : QString();
		QString       value;

		/* A colon names a provider, whose values netcfgd does not show. */
		if (name.isEmpty() || name.contains(QLatin1Char(':'))) {
			*error = QObject::tr("The passphrase of \"%1\" is not in netcfgd's own store, so "
			                     "netcfgd does not show it.").arg(network.name);
			return false;
		}
		if (!connection->secret_get(name, &value, error)) {
			qCInfo(ncfg_wifi_code_log, "the passphrase of a network to share was refused: %s",
			       qPrintable(*error));
			return false;
		}
		QByteArray bytes = value.toUtf8();
		value.fill(QChar(0));
		const bool fits = bytes.size() <= (int)NCFG_WIFI_CODE_PASSPHRASE_MAX && !bytes.isEmpty();
		if (fits) {
			memcpy(from.passphrase, bytes.constData(), (size_t)bytes.size());
		}
		bytes.fill('\0');
		if (!fits) {
			*error = QObject::tr("What is stored for \"%1\" is longer than any passphrase.")
			             .arg(network.name);
			return false;
		}
		from.security = NCFG_WIFI_CODE_WPA;
	} else if (network.security == QLatin1String("open") || network.security == QLatin1String("owe")) {
		from.security = NCFG_WIFI_CODE_OPEN;
	} else {
		*error = QObject::tr("On \"%1\" each person logs in as themselves (802.1X), so there is no "
		                     "one code that lets a phone in.").arg(network.name);
		return false;
	}
	from.hidden = network.hidden;
	from.ssid_size = qMin((size_t)ssid.size(), sizeof(from.ssid));
	memcpy(from.ssid, ssid.constData(), from.ssid_size);
	const bool ok = ncfg_wifi_code_write(&from, text, sizeof(text), why, sizeof(why)) != 0;
	ncfg_wifi_code_wipe(&from);
	if (ok) {
		*code = QString::fromUtf8(text);
	} else {
		*error = QString::fromUtf8(why);
	}
	volatile char *at = text;
	for (size_t left = sizeof(text); left > 0; left--) {
		*at++ = '\0';
	}
	return ok;
}

ncfg_wifi_code_dialog::ncfg_wifi_code_dialog(ncfg_connection *connection, const ncfg_shared_network &network,
                                     QWidget *parent)
    : QDialog(parent), connection(connection), network(network)
{
	auto *layout = new QVBoxLayout(this);

	setWindowTitle(tr("%1 as a code").arg(network.name));
	/* An access point with passwords of its own: whose to give. */
	if (!network.keys.isEmpty()) {
		auto *form = new QFormLayout();

		which = new qtkit_combo_box(this);
		which->setObjectName(QStringLiteral("code_which"));
		if (!network.reference.isEmpty()) {
			which->addItem(tr("everybody's"), network.reference);
		}
		for (const QStringList &key : network.keys) {
			which->addItem(key.value(0), key.value(1));
		}
		form->addRow(tr("password"), which);
		layout->addLayout(form);
		connect(which, &QComboBox::currentIndexChanged, this, [this]() { draw(); });
	}
	view = new fzn_qr_view(this);
	view->setObjectName(QStringLiteral("code_shown"));
	view->setAccessibleName(tr("The code for %1").arg(network.name));
	layout->addWidget(view, 1);
	note = new QLabel(this);
	note->setObjectName(QStringLiteral("code_note"));
	/* The daemon's sentence may hold a `<`. */
	note->setTextFormat(Qt::PlainText);
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	layout->addWidget(buttons);
	draw();
}

bool ncfg_wifi_code_dialog::shown() const
{
	return view->has_code();
}

void ncfg_wifi_code_dialog::draw()
{
	const QString reference = which ? which->currentData().toString() : network.reference;
	QString       code;
	QString       error;

	if (!ncfg_network_code(connection, network, reference, &code, &error)) {
		view->show_text(QString(), FZN_QR_LEVEL_M);
		view->setVisible(false);
		note->setText(error);
		return;
	}
	view->show_text(code, FZN_QR_LEVEL_M);
	code.fill(QChar(0));
	if (!view->has_code()) {
		view->setVisible(false);
		note->setText(view->message_text());
		return;
	}
	const int across = view->modules_across() + 2 * (int)FZN_QR_QUIET;
	const int side = across * qMax(3, code_side / across);

	view->setMinimumSize(side, side);
	view->setVisible(true);
	note->setText(reference.isEmpty()
	                  ? tr("Point a phone's camera at this to join.")
	                  : tr("Point a phone's camera at this to join. It holds the passphrase, so "
	                       "whoever scans it has that too."));
	qCInfo(ncfg_wifi_code_log, "drew a network's code, %s",
	       reference.isEmpty() ? "with no passphrase" : "with its passphrase");
}
