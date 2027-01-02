/*
 * vpn_sign_in.h -- a person signs in to a workplace's VPN (10.1217).
 *
 * Where the workplace asks for a code from a phone, or has a web page for it, no stored
 * password signs in. `ncfg tunnel login` runs openconnect for that, and this is its
 * terminal: what it asks is the label, what is typed goes to it, and a web page opens in
 * the browser by itself. What is typed is kept nowhere.
 */
#ifndef NCFG_VPN_SIGN_IN_H
#define NCFG_VPN_SIGN_IN_H

#include <QDialog>

class QLabel;
class QLineEdit;
class QProcess;
class QPushButton;
class ncfg_connection;

class ncfg_vpn_sign_in : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_vpn_sign_in(const QString &interface, QWidget *parent = nullptr);
	~ncfg_vpn_sign_in() override;

	/* The dialog for INTERFACE where CONNECTION is this machine's: 1 once somebody has
	 * signed in. A sentence in ERROR where it cannot be done from here, and none where the
	 * dialog was closed, which has said why itself. */
	static bool run(const ncfg_connection *connection, const QString &interface, QWidget *parent,
	    QString *error);

	/* What TEXT, said by the command since the last answer, is asking at its end; empty where it asks for
	 * nothing. SECRET is set where the answer is not to be shown. */
	static QString asked_at_end(const QString &text, bool *secret);

private slots:
	void spoke();
	void finished(int code);
	void answer();

private:
	QProcess    *command;
	QLabel      *said;
	QLineEdit   *typed;
	QPushButton *go_button;
	QString      text;
};

#endif /* NCFG_VPN_SIGN_IN_H */
