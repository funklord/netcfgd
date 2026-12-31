/*
 * add_network_dialog.h -- remember a wireless network.
 *
 * The last thing between this client and something an operator uses instead of
 * `nmtui`: joining was only ever possible for networks somebody had already
 * written config for, so every new cafe needed a terminal.
 *
 * WHAT IT IS, UNDERNEATH
 *   A `network` block in a plain text file, written by the daemon because a
 *   desktop client has no permission to write `/etc/netcfgd` itself. Decision
 *   0117: the request carries **typed fields, never config text and never a
 *   path**, because a config file may name a hook and a hook runs as root.
 *
 *   So this dialog collects exactly what that request has room for. It is not a
 *   general configuration editor and must not grow into one -- a field here
 *   that needed a new socket member would be an adapter's needs driving the
 *   model, which constraint 6 refuses.
 *
 * THE ENTERPRISE ARM
 *   A corporate network wants an identity and a password rather than a
 *   passphrase, and asking for the wrong one is not a small thing: the
 *   operator has no passphrase to type, and the box that asks for one gives
 *   them nothing to do. So which fields appear follows the scan, which now
 *   says whether the credential is 802.1X.
 *
 *   Certificates are named, never chosen from disk -- but a `Choose...` button
 *   beside each one bridges the gap, and the way it does is decision 0127 in a
 *   single control. The file is read **here**, by whoever is running this
 *   window, with their own permissions; what crosses the socket is the
 *   **content**, under a name derived from the file. A request naming a path
 *   would be an instruction to open a file as root, which is a far larger
 *   permission than "remember this certificate".
 *
 *   Storing one is the `root` tier while adding a network is `laptop`, so the
 *   button is offered only where the connection holds it. Where it does not,
 *   the field still takes a name somebody else stored -- and says so, rather
 *   than presenting a button that fails after the operator picked a file.
 *
 * WHAT NETCFGD'S OWN STATION MAKES OF IT
 *   A radio with `backend = "netcfgd"` joins 802.1X by PEAP, TTLS or EAP-TLS
 *   against a CA, and nothing else (10.1105): there is no wpa_supplicant beside
 *   it to join the rest. So where a radio here is the station's, the dialog says
 *   before Add when this network would not be joined on it, and why -- for a
 *   missing CA, why that is refused at all. Said, never refused: the network is
 *   still somebody's to add. The rule is station_fit.h's copy of the daemon's.
 *
 *   There is no server-name field. `wifi_add` carries no `domain_suffix_match`
 *   (ncfg_eap_t has none), so a CA alone pins the server here; a name is set
 *   afterwards in the saved network's dialog.
 *
 * WHAT IT DOES WITH THE PASSPHRASE
 *   Sends it, once, and forgets it. The daemon writes it through the secret
 *   provider and the config file keeps an `@secret:` reference, so nothing
 *   here or anywhere else can read it back (0029, 0031). The field is
 *   `QLineEdit::Password` and the dialog holds no copy after it closes.
 *
 * WHY IT IS PREFILLED
 *   Opened from a selected scan row, so the SSID is the exact octets the radio
 *   saw rather than something retyped -- an SSID is not guaranteed to be text,
 *   and a network whose name does not render is exactly the one somebody would
 *   type wrongly.
 */
#ifndef NCFG_ADD_NETWORK_DIALOG_H
#define NCFG_ADD_NETWORK_DIALOG_H

#include "ncfg_connection.h"

#include <QDialog>
#include <QString>
#include <QStringList>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class qtkit_choice_edit;
class QPushButton;

class ncfg_connection;

/*
 * A secret name derived from a chosen file's name.
 *
 * Free rather than a member because it is a pure string rule with a great many
 * ways to be wrong, and a test can reach it here. The daemon refuses a name
 * with a path separator, a quote, a backslash, a control character, a leading
 * dot or `..`, and anything over 64 bytes; this produces one that passes, so
 * that an operator who chose `corp ca (1).pem` -- an ordinary thing to have on
 * disk -- is not told their file name is unusable.
 */
QString ncfg_secret_name_for(const QString &path);

/*
 * The SSID a typed name stands for: its UTF-8 octets as lowercase hex, which
 * is what `wifi_add` takes. Empty where there is no name or it is longer than
 * the 32 octets an SSID can hold, so a caller can refuse it before asking.
 *
 * Only for a hidden network. Every other one comes from a scan row, as exact
 * octets; this is the one case with no row to take them from, and the name
 * the operator was told is the best there is.
 */
QString ncfg_ssid_hex_for(const QString &name);

/*
 * Ask for the two things a hidden network's dialog needs and no scan can say:
 * its name, and which credential it wants. Returns false if the operator
 * cancelled. Then open ncfg_add_network_dialog with what this filled in, and
 * call set_hidden() on it.
 */
bool ncfg_ask_hidden_network(QWidget *parent, QString *ssid_hex, QString *shown, bool *secured,
                             bool *enterprise, bool *owe);

class ncfg_add_network_dialog : public QDialog {
	Q_OBJECT

public:
	/* `ssid_hex` and `shown` come from the scan row: the first is what gets
	 * sent, the second is what the operator recognises. `secured` decides
	 * whether a credential is asked for at all, and `enterprise` decides
	 * which kind. */
	ncfg_add_network_dialog(ncfg_connection *connection, const QString &ssid_hex,
	            const QString &shown, bool secured, bool enterprise,
	            QWidget *parent = nullptr);

	/* The id the operator gave, which is empty where they left the daemon
	 * to choose one. Read after the dialog is accepted. */
	QString chosen_id() const;
	/* Tick, and lock, "does not broadcast its name". For a network added by
	 * typed name: it was never heard, so unticking it would write a block
	 * the supplicant never probes for. */
	void set_hidden();
	/* An OWE network: encrypted, and nothing to type. Opened as an open
	 * one -- `secured` is false for both -- and then told which it is, so
	 * the row says so and the request carries `owe` (0227). */
	void set_owe();
	/* What a scanned code said besides the name (10.1156): put in the fields,
	 * for the person to look at and press Add. `proto` is `wpa3` or empty. */
	void fill(const QString &passphrase, const QString &proto, bool hidden);
	/* The radios netcfgd's own station drives, which the dialog asks the
	 * daemon for as it opens; set here by a caller that already knows, or a
	 * test that has no daemon. The note about what the station leaves out is
	 * said again at once. */
	void set_station_radios(const QStringList &radios);
	/* The 802.1X half of the request Add sends, as the form stands: empty
	 * fields are "not given", and the connection sends them as nothing. */
	ncfg_connection::eap_request eap_fields() const;

private slots:
	void submit();
	void revalidate();
	/* TLS presents a certificate and the others present a password, so the
	 * method decides which of the two the dialog asks for. Changing it after
	 * typing must not leave the wrong field filled in and hidden. */
	void method_changed();
	/* Read a certificate from disk and hand its content to the daemon. Two
	 * buttons share one slot, distinguished by which field is being filled,
	 * because the difference between them is a name and nothing else. */
	void choose_ca_certificate();
	void choose_client_certificate();

private:
	ncfg_connection *connection;
	QString          ssid_hex;
	QLineEdit       *id;
	QLineEdit       *passphrase;
	QComboBox       *proto;
	QCheckBox       *hidden;
	QLabel          *note;
	/* What netcfgd's own station would do with this network, where a radio
	 * here is driven by it (10.1105): kept apart from `note`, which carries
	 * the daemon's refusals and the TLS hint. */
	QLabel          *station_note = nullptr;
	QStringList      station_radios;
	QPushButton     *add_button;
	bool             secured;
	bool             enterprise;
	bool             owe = false;
	/* The row saying what protects an open network, relabelled by
	 * set_owe(). Null where the network wants a credential. */
	QLabel          *security_label = nullptr;

	/* The enterprise arm. All null when the network is not one, which is
	 * what submit() and revalidate() test rather than carrying a second
	 * flag that could disagree with the widgets. */
	QComboBox  *eap_method;
	QLineEdit  *eap_identity;
	QLineEdit  *eap_anonymous;
	qtkit_choice_edit *eap_phase2;
	qtkit_choice_edit *eap_ca_cert;
	qtkit_choice_edit *eap_client_cert;
	/* The row labels, kept so the password row can be relabelled and the
	 * client-certificate row shown only for `tls`. */
	QLabel     *passphrase_label;
	QLabel     *client_cert_label;
	/* Null where the connection does not hold `root`, which is the same
	 * test the constructor makes once rather than each time. */
	QPushButton *ca_cert_button;
	QPushButton *client_cert_button;

	/* Read a certificate and store it, returning the name it went under, or
	 * an empty string if nothing was stored. */
	QString store_certificate(const QString &role);
};

#endif /* NCFG_ADD_NETWORK_DIALOG_H */
