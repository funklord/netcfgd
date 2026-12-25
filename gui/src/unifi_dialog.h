/*
 * unifi_dialog.h -- one `unifi` block, written as a drop-in of its own, and
 * the WiFi broadcasts inside it (project.md 10.1114, 10.1123).
 *
 * The controller's address, its key as a reference to the secret store, its
 * site, and the certificate it is recognised by -- which can be asked of the
 * controller from the daemon's host, as `ncfg unifi fingerprint` does, and is
 * offered for the person to compare and take, never taken for them. Then the
 * block's `vlan` and `access_point` blocks. Saving writes the block; the plan
 * says what would change on the controller.
 *
 * Asking for the certificate, saving and deleting are each sent off the
 * window's thread (10.1104): the first is a TLS handshake with a machine that
 * may not answer for the daemon's 3 s.
 */
#ifndef NCFG_UNIFI_DIALOG_H
#define NCFG_UNIFI_DIALOG_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QDialog>
#include <QString>
#include <QStringList>

class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class ncfg_word_checks;
class qtkit_choice_edit;
class qtkit_combo_box;

/* The block a controller is saved as. */
QString ncfg_unifi_block(const ncfg_unifi_row &controller);
/* Whether the controller is the one its block pins, as a person reads it. */
QString ncfg_unifi_pin_text(const ncfg_unifi_row &controller);

/* One `access_point` of a controller's block: nothing is saved from here, the
 * controller's dialog saves the block it is in. */
class ncfg_unifi_access_point_dialog : public QDialog {
	Q_OBJECT

public:
	ncfg_unifi_access_point_dialog(const ncfg_unifi_access_point_row &existing,
	                               const QStringList &vlans, const QStringList &secrets,
	                               QWidget *parent = nullptr);
	/* The form as an access point; false with the sentence where it is none. */
	bool compose(ncfg_unifi_access_point_row *out, QString *why) const;
	ncfg_unifi_access_point_row result_point() const { return chosen; }

private slots:
	void submit();

private:
	ncfg_unifi_access_point_row before;
	ncfg_unifi_access_point_row chosen;
	QLineEdit         *ssid;
	qtkit_combo_box   *vlan;
	ncfg_word_checks  *bands;
	qtkit_combo_box   *security;
	qtkit_choice_edit *passphrase;
	qtkit_combo_box   *proto;
	qtkit_combo_box   *enabled;
	qtkit_combo_box   *hidden;
	qtkit_combo_box   *fast_roaming;
	qtkit_combo_box   *steering;
	qtkit_combo_box   *isolate_stations;
	QLabel            *note;
};

class ncfg_unifi_dialog : public QDialog {
	Q_OBJECT

public:
	ncfg_unifi_dialog(ncfg_connection *connection, const ncfg_unifi_row &existing,
	                  const QStringList &secrets, QWidget *parent = nullptr);

	QString outcome() const { return summary; }
	bool busy() const { return write.reading() || asking.reading(); }
	bool wait_write(int ms = 10000) const { return write.wait(ms) && asking.wait(ms); }
	bool compose(ncfg_unifi_row *out, QString *why) const;
	/* What a test or a person adds without the sub-dialog's window. */
	void add_access_point(const ncfg_unifi_access_point_row &point);

private slots:
	void submit();
	void remove();
	void ask_certificate();
	void take_certificate();
	void add_vlan();
	void drop_vlan();
	void new_access_point();
	void edit_access_point();
	void drop_access_point();

private:
	void add_vlan_row(const ncfg_unifi_vlan_row &vlan);
	void show_access_points();
	QStringList vlan_names() const;
	void send(const QString &drop_in, const QString &text, bool deleting);
	void writing(bool busy);

	ncfg_connection   *connection;
	ncfg_unifi_row     before;
	QStringList        secret_names;
	QString            summary;
	QString            offered;
	QList<ncfg_unifi_access_point_row> points;

	QLineEdit         *name;
	QLineEdit         *url;
	qtkit_choice_edit *api_key;
	QLineEdit         *site;
	QLineEdit         *certificate;
	QPushButton       *ask_button;
	QLabel            *offer;
	QPushButton       *take_button;
	QTableWidget      *vlans;
	QTableWidget      *access_points;
	QLabel            *note;
	QPushButton       *save_button;
	QPushButton       *drop_button = nullptr;
	ncfg_pane_read     write;
	ncfg_pane_read     asking;
};

#endif /* NCFG_UNIFI_DIALOG_H */
