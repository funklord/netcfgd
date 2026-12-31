/*
 * wifi_code_dialog.h -- a network, shown as the code a phone's camera joins by
 * (project.md 10.1156).
 *
 * A saved network or an access point this machine runs. The code holds the
 * passphrase, so what may be shown is `secret_get`'s answer and nothing else:
 * the daemon gives it to the `root` tier on its own machine and refuses everybody
 * else, a window open on another host included, and what it says is what is
 * shown here (0328). A network with no passphrase is anybody's to share.
 */
#ifndef NCFG_WIFI_CODE_DIALOG_H
#define NCFG_WIFI_CODE_DIALOG_H

#include <QDialog>
#include <QList>
#include <QString>
#include <QStringList>

class QComboBox;
class QLabel;
class fzn_qr_view;
class ncfg_connection;

/* What there is to share, from a row of either list. */
struct ncfg_shared_network {
	QString            name;      /* as the person knows it */
	QString            ssid;      /* hex octets */
	QString            security;  /* the document's word */
	QString            reference; /* the passphrase's `@secret:`, or empty */
	bool               hidden = false;
	QList<QStringList> keys;      /* an access point's own: name, reference, zone */
};

/* The code for `network`, with the passphrase `reference` names. False with the
 * reason in `error`, the daemon's own where it refused. The caller wipes it. */
bool ncfg_network_code(ncfg_connection *connection, const ncfg_shared_network &network,
                     const QString &reference, QString *code, QString *error);

class ncfg_wifi_code_dialog : public QDialog {
	Q_OBJECT

public:
	ncfg_wifi_code_dialog(ncfg_connection *connection, const ncfg_shared_network &network,
	                  QWidget *parent = nullptr);

	/* The code is drawn; false where it was refused, and why is on screen. */
	bool shown() const;

private:
	/* Ask for the passphrase chosen, and draw. */
	void draw();

	ncfg_connection    *connection;
	ncfg_shared_network network;
	QComboBox          *which = nullptr;
	fzn_qr_view        *view;
	QLabel             *note;
};

#endif /* NCFG_WIFI_CODE_DIALOG_H */
