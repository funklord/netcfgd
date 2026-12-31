/*
 * share_dialog.h -- the internet shared over wifi, in one step (10.1163).
 *
 * A hotspot was the access point's dialog, then the interface's for an address
 * and a DHCP server, then the uplink's for forwarding and NAT, and for guests
 * the zones and the firewall. This asks what a person knows -- a name, a
 * password, whether they are guests -- and netcfgd composes the rest from its
 * own configuration (`wifi_share`), refusing in words where it cannot.
 *
 * What is written is in force at once and is taken back by itself unless
 * *Keep it* is pressed in time, as a firewall's take-over is: it changes the
 * link this machine goes out by. Afterwards each block is changed where it is
 * always changed, and nothing here is needed for it.
 */
#ifndef NCFG_SHARE_DIALOG_H
#define NCFG_SHARE_DIALOG_H

#include <QDialog>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTimer;
class ncfg_connection;

class ncfg_share_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_share_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

signals:
	/* The machine's configuration is another one now, or the old one again. */
	void changed();

private slots:
	void share();
	void keep();
	void put_back();
	void tick();

private:
	void settled(const QString &text);
	void show_step(bool waiting);

	ncfg_connection *connection;
	QLineEdit       *name;
	QLineEdit       *password;
	QCheckBox       *guests;
	QLabel          *said;
	QPushButton     *share_button;
	QPushButton     *keep_button;
	QPushButton     *back_button;
	QPushButton     *close_button;
	QTimer          *clock;
	int              seconds_left = 0;
};

#endif /* NCFG_SHARE_DIALOG_H */
