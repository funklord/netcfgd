/*
 * campus_dialog.h -- a university's wifi, from the file it hands out (10.1188).
 *
 * The file says everything but who one is, so that is all this asks. The server's names and
 * the certificate to know it by go with it, which are what is left out by hand.
 */
#ifndef NCFG_CAMPUS_DIALOG_H
#define NCFG_CAMPUS_DIALOG_H

extern "C" {
#include "ncfg_eap_config.h"
}

#include <QDialog>

class QLabel;
class QLineEdit;
class QPushButton;
class ncfg_connection;

class ncfg_campus_dialog : public QDialog {
	Q_OBJECT

public:
	/* TEXT is the file. Where it cannot be used the dialog says why and offers nothing. */
	ncfg_campus_dialog(ncfg_connection *connection, const QByteArray &text,
	    QWidget *parent = nullptr);
	~ncfg_campus_dialog() override;

	/* The network that was added, for the caller to join. */
	QString ssid_hex() const { return QString::fromLatin1(QByteArray(file.ssid).toHex()); }
	QString network() const { return QString::fromUtf8(file.ssid); }

private slots:
	void look();
	void join();

private:
	ncfg_connection       *connection;
	ncfg_eap_config_file_t file;
	bool                   usable;
	QLineEdit             *identity = nullptr;
	QLineEdit             *password = nullptr;
	QLabel                *said;
	QPushButton           *join_button;
};

#endif /* NCFG_CAMPUS_DIALOG_H */
