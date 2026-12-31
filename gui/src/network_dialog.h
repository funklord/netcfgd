/*
 * View, change or hand-write one wireless network.
 *
 * **The other dialog adds what a scan found; this one edits what the document
 * holds.** `add_network_dialog` is built from a scan row -- its security type
 * is fixed at construction because the access point already said what it was
 * -- so it cannot open an existing network, and it cannot add one that is not
 * in range. Both are things an operator asks for, and neither had anywhere to
 * happen.
 *
 * Every field whose values are a closed set is a list, for the reason the dns
 * tab's modes are: this writes a configuration drop-in through the daemon, and
 * a box an operator could type a block into would be 0117's remote code
 * execution with a nicer font. The dialog composes the block from choices it
 * made; what an operator types is only ever a *value* in a key this file
 * chose -- an identity, a certificate path, a metric.
 *
 * **The credential is not shown and does not have to be re-entered.** netcfgd
 * writes `psk = "@secret:<id>"` and keeps the passphrase in the secret store,
 * so an edit that rewrites the block leaves the reference alone and the
 * credential survives. The passphrase field is blank for "keep what is there",
 * which is also why it can never display one: this dialog has no way to read
 * it back and should not.
 */

#ifndef NCFG_NETWORK_DIALOG_H
#define NCFG_NETWORK_DIALOG_H

#include "dns_security.h"
#include "ncfg_connection.h"

#include <QDialog>

class qtkit_choice_edit;
class QCheckBox;
class QComboBox;
class QFormLayout;
class QTableWidget;
class ncfg_addressing_editor;
class ncfg_route_editor;
class ncfg_hooks_editor;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class ncfg_connection;

class ncfg_network_dialog : public QDialog {
	Q_OBJECT

public:
	/*
	 * `existing` empty means a network being written by hand: the id is asked
	 * for and every field starts at its default. Otherwise the id is fixed --
	 * it is the block's name and the drop-in's filename, and changing it would
	 * be writing a second network rather than editing this one.
	 */
	ncfg_network_dialog(ncfg_connection *connection, const ncfg_saved_network_row &existing,
	            QWidget *parent = nullptr);

	/* What was written, for the caller's status line. */
	QString outcome() const { return summary; }
	/* The block Save would write, as the form stands. For a test: an
	 * untouched form must write what it opened with and no key more. */
	QString written() const { return block_text(); }
	/* The radios netcfgd's own station drives, asked of the daemon as the
	 * dialog opens; set by a test that has none. Says the station's verdict
	 * on this network again at once. */
	void set_station_radios(const QStringList &radios);

private slots:
	void submit();
	void security_changed();
	void revalidate();

private:
	QString block_text() const;
	/* The reference the credential is written as: the one the document
	 * already holds where this network keeps the same kind of credential,
	 * and `@secret:<id>` for one being made (10.611). */
	QString credential_reference() const;

	ncfg_connection *connection;
	ncfg_saved_network_row  before;
	bool             editing;
	QString          summary;

	QLineEdit   *id;
	QLineEdit   *ssid_hex;
	QComboBox   *security;
	/* The block as the dialog opened with it: the same at Save is no change. */
	QString      opened_with;
	QComboBox   *proto;
	QComboBox   *eap_method;
	QLineEdit   *identity;
	QLineEdit   *anonymous_identity;
	qtkit_choice_edit *phase2;
	qtkit_choice_edit *ca_cert;
	qtkit_choice_edit *client_cert;
	/* The two an enterprise network can carry that the dialog had no field
	 * for, so Save dropped them (10.611): the name the server's certificate
	 * must carry, and a TLS client's key. */
	QLineEdit   *domain_suffix_match;
	qtkit_choice_edit *private_key;
	QLineEdit   *credential;
	QSpinBox    *metric;
	QCheckBox   *autoconnect;
	QCheckBox   *hidden;
	QCheckBox   *metered;
	/* The addressing list and route table the interface dialog uses too
	 * (10.615). */
	ncfg_addressing_editor *addressing;
	/* Fields since 10.612: the access points it is pinned to, roaming, and
	 * the network's own routes and resolution. */
	QLineEdit    *bssid;
	QCheckBox    *roam;
	QSpinBox     *roam_signal;
	QSpinBox     *roam_interval;
	QSpinBox     *roam_slow_interval;
	ncfg_route_editor *routes;
	/* The network's hooks, and whether their scripts could be read (10.616). */
	ncfg_hooks_editor *hooks;
	QComboBox    *dns_mode;
	QLineEdit    *dns_servers;
	QLineEdit    *dns_search;
	QLineEdit    *dns_domains;
	/* DNS over TLS and DNSSEC, and the mode of the global block. */
	ncfg_dns_security dns_security;
	QString           dns_host_mode;
	QFormLayout  *form_layout;
	QLabel      *note;
	/* What netcfgd's own station would do with this 802.1X network
	 * (10.1105), apart from `note`, which says why Save is refused. */
	QLabel      *station_note = nullptr;
	QStringList  station_radios;
	void         update_station_note();
	QPushButton *save_button;
};

#endif
