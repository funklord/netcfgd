/*
 * switch_dialog.h -- one `managed_switch` block, written as a drop-in of its
 * own (project.md 10.1117, 10.1123).
 *
 * The switch's address and SNMP words, its credentials as references to the
 * secret store and never as values, the uplinks that must keep this host's
 * way in, and each port's part in the VLANs the block sets: untagged in one,
 * tagged in others, its alias, PoE and admin state. Saving writes the block
 * and nothing else; what it would set on the switch is in the plan, and an
 * apply is confirmed as every other.
 *
 * The save and the delete are sent off the window's thread (10.1104): the
 * daemon compiles the document before it answers, and on another host the
 * answer comes over the network.
 */
#ifndef NCFG_SWITCH_DIALOG_H
#define NCFG_SWITCH_DIALOG_H

#include "ncfg_connection.h"
#include "pane_read.h"
#include "switch_vlans.h"

#include <QDialog>
#include <QString>
#include <QStringList>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;
class qtkit_choice_edit;
class qtkit_combo_box;

/* The block a switch is saved as. */
QString ncfg_switch_block(const ncfg_managed_switch_row &sw);
/* A config file's string, quoted and escaped as its lexer reads one. */
QString ncfg_config_quoted(const QString &text);

class ncfg_switch_dialog : public QDialog {
	Q_OBJECT

public:
	/* `existing` with an empty name means a switch being written; `secrets`
	 * are the stored secrets' names, offered for its credentials. */
	ncfg_switch_dialog(ncfg_connection *connection, const ncfg_managed_switch_row &existing,
	                   const QStringList &secrets, QWidget *parent = nullptr);

	QString outcome() const { return summary; }
	/* A save or a delete is out; for a test, which waits on it. */
	bool busy() const { return write.reading(); }
	bool wait_write(int ms = 10000) const { return write.wait(ms); }
	/* What the form says, as the block it would save; false with the
	 * sentence where it cannot be one. */
	bool compose(ncfg_managed_switch_row *out, QString *why) const;

private slots:
	void submit();
	void remove();
	void start_from_switch();
	void add_vlan();
	void drop_vlan();

private:
	void add_vlan_row(int vid, const QString &name, bool wanted);
	void add_port_row(const QString &port);
	void fill_ports(const QMap<QString, ncfg_switch_membership> &held);
	void send(const QString &drop_in, const QString &text, bool deleting);

	ncfg_connection         *connection;
	ncfg_managed_switch_row  before;
	QString                  summary;

	QLineEdit         *name;
	QLineEdit         *address;
	qtkit_combo_box   *version;
	QSpinBox          *snmp_port;
	QLineEdit         *user;
	qtkit_combo_box   *auth;
	qtkit_combo_box   *privacy;
	qtkit_choice_edit *auth_secret;
	qtkit_choice_edit *privacy_secret;
	qtkit_choice_edit *community_secret;
	QLineEdit         *uplinks;
	QSpinBox          *management_vlan;
	QLineEdit         *system_name;
	QLineEdit         *location;
	QLineEdit         *contact;
	QCheckBox         *save_on_switch;
	QTableWidget      *vlans;
	QTableWidget      *ports;
	QLabel            *note;
	QPushButton       *save_button;
	QPushButton       *drop_button = nullptr;
	ncfg_pane_read     write;
};

#endif /* NCFG_SWITCH_DIALOG_H */
