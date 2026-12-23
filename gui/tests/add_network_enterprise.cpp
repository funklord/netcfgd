/*
 * add_network_enterprise.cpp -- the add dialog asks for the credential the
 * network actually uses.
 *
 * A corporate network needs an identity and a password; a home one needs a
 * passphrase. Asking for the wrong one is not a cosmetic fault: the operator
 * has no passphrase to type, so the dialog gives them nothing to do and no
 * reason why. Until this arm existed the answer to "can I add a corporate
 * network from the GUI" was no, and the dialog did not say so.
 *
 * The properties worth pinning are the ones a later edit could quietly break,
 * and each has a way of failing that still looks like a working dialog:
 *
 *   - An enterprise network offers no `proto`. It pins the generation
 *     protecting a passphrase, an enterprise network negotiates its own, and
 *     the daemon refuses the pair -- so a control here would collect an answer
 *     that guarantees a refusal.
 *   - TLS asks for a certificate and the rest ask for a password. The
 *     supplicant refuses the network outright if given the other, so this is
 *     correctness rather than presentation.
 *   - The field that is hidden is also cleared. A hidden field holding text is
 *     a value the operator cannot see and submit() would send.
 *   - `Add` stays disabled until the daemon would accept the request, which is
 *     the same courtesy the wifi tab's greyed join button pays.
 *
 * No daemon and no radio: the dialog is constructed against a connection that
 * never connects, because nothing here presses Add.
 */

#include "../src/add_network_dialog.h"
#include "../src/ncfg_connection.h"
#include "../src/station_fit.h"

#include <QApplication>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QStringList>

#include <cstdio>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "add_network_enterprise: %-56s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* By object name rather than by walking the layout or matching on wording.
 * The layout is what the dialog is free to rearrange, and the first version of
 * this probe matched placeholder text -- where the server certificate's differs
 * from the client certificate's only by an "optional" prefix, so `contains`
 * found the wrong field and the failure looked like a bug in the dialog. */
static QLineEdit *edit(QWidget *of, const char *name)
{
	return of->findChild<QLineEdit *>(QString::fromUtf8(name));
}

static QPushButton *add_button_of(QWidget *of)
{
	const QList<QPushButton *> buttons = of->findChildren<QPushButton *>();
	for (QPushButton *candidate : buttons) {
		if (candidate->text() == QStringLiteral("Add")) {
			return candidate;
		}
	}
	return nullptr;
}

int main(int argc, char **argv)
{
	QApplication app(argc, argv);
	ncfg_connection connection;

	/* An ordinary secured network first, as the control: without it a probe
	 * that found no EAP widgets anywhere would pass the enterprise case for
	 * the wrong reason. */
	{
		ncfg_add_network_dialog dialog(&connection, QStringLiteral("686f6d65"),
		                   QStringLiteral("home"), true, false);
		check(dialog.findChildren<QComboBox *>().size() == 1,
		      "a personal network offers the generation and nothing else");
		check(edit(&dialog, "eap_identity") == nullptr,
		      "and asks for no identity");
	}

	ncfg_add_network_dialog dialog(&connection, QStringLiteral("656475726f616d"),
	                   QStringLiteral("eduroam"), true, true);

	QLineEdit *identity = edit(&dialog, "eap_identity");
	/* Drop-downs of the stored names that still take one typed (0127): the
	 * typing is done in their line edits. */
	auto *client_box = dialog.findChild<QComboBox *>(QStringLiteral("eap_client_cert"));
	auto *ca_box = dialog.findChild<QComboBox *>(QStringLiteral("eap_ca_cert"));
	QLineEdit *client_cert = client_box ? client_box->lineEdit() : nullptr;
	QLineEdit *ca_cert = ca_box ? ca_box->lineEdit() : nullptr;
	QPushButton *add = add_button_of(&dialog);
	check(identity != nullptr, "an enterprise network asks for an identity");
	check(add != nullptr, "the dialog has an Add button");
	if (!identity || !client_cert || !add) {
		return 1;
	}

	QLineEdit *password = edit(&dialog, "eap_password");
	check(password != nullptr, "and for a password");
	if (!password) {
		return 1;
	}
	check(password->echoMode() == QLineEdit::Password, "which is never echoed");
	check(ca_cert != nullptr && ca_cert != client_cert,
	      "the two certificate fields are two fields");

	QComboBox *method = nullptr;
	const QList<QComboBox *> combos = dialog.findChildren<QComboBox *>();
	for (QComboBox *candidate : combos) {
		if (candidate->findData(QStringLiteral("peap")) >= 0) {
			method = candidate;
		}
	}
	check(method != nullptr, "and offers the EAP methods");
	if (!method) {
		return 1;
	}
	/* The drop-downs that take a typed value too -- the inner method and the
	 * two certificates -- are not choices of a generation. */
	qsizetype choosers = 0;
	for (QComboBox *candidate : combos) {
		if (!candidate->isEditable()) {
			choosers++;
		}
	}
	check(choosers == 1,
	      "and offers no generation, which the daemon would refuse beside eap");

	check(!add->isEnabled(), "Add is refused with nothing filled in");
	identity->setText(QStringLiteral("you@corp.example"));
	check(!add->isEnabled(), "and with an identity but no credential");
	password->setText(QStringLiteral("hunter2"));
	check(add->isEnabled(), "and allowed once both are there");

	/* The method decides which credential is asked for, and the switch has to
	 * take the other one away rather than leave it filled in and hidden. */
	method->setCurrentIndex(method->findData(QStringLiteral("tls")));
	check(password->text().isEmpty(), "switching to TLS clears the password");
	check(!add->isEnabled(), "and Add waits for the certificate instead");
	client_cert->setText(QStringLiteral("corp-crt"));
	check(add->isEnabled(), "which a stored certificate's name satisfies");

	method->setCurrentIndex(method->findData(QStringLiteral("peap")));
	check(client_cert->text().isEmpty(), "switching back clears the certificate");
	check(!add->isEnabled(), "and Add waits for the password again");

	/* The Choose buttons, and the tier that decides whether they work.
	 * Nothing is connected here, so the connection holds nothing -- which is
	 * the interesting case: a window that cannot store a secret must say so
	 * on the control rather than after a file has been chosen. */
	QPushButton *ca_choose = dialog.findChild<QPushButton *>(QStringLiteral("eap_ca_cert_choose"));
	QPushButton *cert_choose =
	    dialog.findChild<QPushButton *>(QStringLiteral("eap_client_cert_choose"));
	check(ca_choose != nullptr && cert_choose != nullptr,
	      "each certificate field has a Choose button");
	if (!ca_choose || !cert_choose) {
		return 1;
	}
	check(!ca_choose->isEnabled(),
	      "which is disabled without the admin tier rather than absent");
	check(ca_choose->toolTip().contains(QStringLiteral("admin tier")),
	      "and says which tier is missing");
	check(ca_choose->toolTip().contains(QStringLiteral("ncfg secret set")),
	      "and what somebody who has it would run");

	/* The name a chosen file is stored under. The daemon refuses a name with
	 * a separator, a quote, a leading dot, `..`, or over 64 bytes, so each of
	 * those has to come out of an ordinary file name rather than be reported
	 * back to the operator as their problem. */
	struct {
		const char *path;
		const char *expected;
	} names[] = {
		{ "/home/me/corp-ca.pem", "corp-ca" },
		{ "/home/me/corp ca (1).pem", "corp-ca-1" },
		{ "/home/me/.hidden.pem", "hidden" },
		{ "/home/me/../escape.pem", "escape" },
		{ "/home/me/quote\"slash\\.pem", "quote-slash" },
	};
	for (const auto &probe : names) {
		const QString got = ncfg_secret_name_for(QString::fromUtf8(probe.path));
		const bool same = got == QString::fromUtf8(probe.expected);
		if (!same) {
			fprintf(stderr, "add_network_enterprise: %s -> \"%s\", wanted \"%s\"\n",
			    probe.path, got.toUtf8().constData(), probe.expected);
		}
		check(same, "a chosen file becomes a name the daemon accepts");
	}

	/* Every rule the daemon states, checked on the results rather than on the
	 * inputs: a name that passes each of these is one it will not refuse. */
	for (const auto &probe : names) {
		const QString got = ncfg_secret_name_for(QString::fromUtf8(probe.path));
		check(!got.isEmpty() && got.size() <= 64 && !got.contains(QLatin1Char('/'))
		          && !got.contains(QLatin1Char('"')) && !got.contains(QLatin1Char('\\'))
		          && !got.startsWith(QLatin1Char('.')) && !got.contains(QStringLiteral("..")),
		      "and one that breaks none of usable_id's rules");
	}

	const QString long_name = ncfg_secret_name_for(
	    QStringLiteral("/home/me/") + QString(200, QLatin1Char('a')) + QStringLiteral(".pem"));
	check(long_name.size() == 64, "a very long file name is cut to the 64 bytes allowed");

	/* **What an untouched form sends: what was typed, and nothing it was
	 * not.** Empty is "not given", which the connection sends as nothing, so
	 * the daemon writes no `phase2`, no `anonymous_identity` and no
	 * certificate somebody did not choose. */
	{
		ncfg_add_network_dialog fresh(&connection, QStringLiteral("636f7270"),
		                  QStringLiteral("corp"), true, true);
		edit(&fresh, "eap_identity")->setText(QStringLiteral("me"));
		const ncfg_connection::eap_request sent = fresh.eap_fields();
		check(sent.method == QStringLiteral("peap") && sent.identity == QStringLiteral("me"),
		      "an untouched form sends the method shown and the identity typed");
		check(sent.anonymous_identity.isEmpty() && sent.phase2.isEmpty() &&
		          sent.ca_cert.isEmpty() && sent.client_cert.isEmpty(),
		      "and nothing else, so no key is written that was not set");

		/* The station's verdict, said before Add (10.1105). No radio is the
		 * station's without a daemon, so nothing is said until one is. */
		auto *said = fresh.findChild<QLabel *>(QStringLiteral("station_note"));
		check(said && said->isHidden(), "with no radio on netcfgd's station, no note");
		fresh.set_station_radios({ QStringLiteral("wlan0") });
		check(said && !said->isHidden() && said->text().contains(QStringLiteral("wlan0")),
		      "with one, a network with no CA is said not to be joined there");
		check(said && said->text().contains(QStringLiteral("whoever answers")) &&
		          said->text().contains(QStringLiteral("unchecked")),
		      "and why that matters: wpa_supplicant would join it unchecked");
		auto *ca = fresh.findChild<QComboBox *>(QStringLiteral("eap_ca_cert"));
		auto *inner = fresh.findChild<QComboBox *>(QStringLiteral("eap_phase2"));
		auto *chosen = fresh.findChild<QComboBox *>(QStringLiteral("eap_method"));
		if (!ca || !inner || !chosen) {
			check(false, "the CA, inner method and method fields are there");
			return 1;
		}
		ca->setEditText(QStringLiteral("corp-ca"));
		check(said->isHidden(), "PEAP against a CA is joined, and nothing is said");
		inner->setEditText(QStringLiteral("auth=GTC"));
		check(!said->isHidden() && said->text().contains(QStringLiteral("MSCHAPv2")),
		      "another inner method is said, naming the one the station does");
		inner->setEditText(QStringLiteral("auth=MSCHAPV2"));
		check(said->isHidden(), "PEAP's own inner method, written out, is joined");
		chosen->setCurrentIndex(chosen->findData(QStringLiteral("ttls")));
		check(!said->isHidden(), "TTLS with MSCHAPv2 inside is not");
		inner->setEditText(QStringLiteral("PAP"));
		check(said->isHidden(), "TTLS with PAP is");
		chosen->setCurrentIndex(chosen->findData(QStringLiteral("pwd")));
		check(!said->isHidden() && said->text().contains(QStringLiteral("EAP-PWD")) &&
		          said->text().contains(QStringLiteral("wpa_supplicant")),
		      "EAP-PWD is said, and what does join it");
		chosen->setCurrentIndex(chosen->findData(QStringLiteral("tls")));
		inner->setEditText(QString());
		check(said->isHidden(), "EAP-TLS against a CA is joined before its certificate is typed");
	}

	/* The rule itself, for the shapes only a written document has: an
	 * estate's secret, and a certificate by a relative path. */
	{
		ncfg_eap_shape shape;
		shape.method = QStringLiteral("peap");
		shape.ca_cert = QStringLiteral("/etc/ssl/corp.pem");
		shape.password = QStringLiteral("@secret:estate:corp");
		check(ncfg_station_leaves_out(shape).contains(QStringLiteral("estate")),
		      "an estate's password is left to wpa_supplicant");
		shape.password = QStringLiteral("@secret:keyring:corp");
		check(ncfg_station_leaves_out(shape).isEmpty(), "a keyring's is read by the station");
		shape.ca_cert = QStringLiteral("corp.pem");
		check(ncfg_station_leaves_out(shape).contains(QStringLiteral("absolute")),
		      "a CA by a relative path is not");
		bool no_ca = false;
		shape.ca_cert.clear();
		check(!ncfg_station_leaves_out(shape, &no_ca).isEmpty() && no_ca,
		      "and no CA is told apart from the rest");
		check(ncfg_station_note({}, ncfg_station_leaves_out(shape), true).isEmpty(),
		      "a note needs a radio to be about");
	}

	/* A saved network's row, as the wifi tab marks it: its own reference for
	 * the password, and its certificates as the document wrote them. */
	{
		ncfg_saved_network_row saved;
		saved.security = QStringLiteral("eap");
		saved.eap_method = QStringLiteral("ttls");
		saved.phase2 = QStringLiteral("auth=PAP");
		saved.ca_cert = QStringLiteral("@secret:corp-ca");
		saved.credential_reference = QStringLiteral("@secret:estate:corp");
		check(ncfg_station_leaves_out(ncfg_eap_shape_of(saved)).contains(QStringLiteral("estate")),
		      "a saved network's password reference is the one judged");
		saved.credential_reference = QStringLiteral("@secret:corp");
		check(ncfg_station_leaves_out(ncfg_eap_shape_of(saved)).isEmpty(),
		      "and one in this machine's store is joined");
		saved.security = QStringLiteral("psk");
		check(ncfg_eap_shape_of(saved).method.isEmpty(), "a network that is not 802.1X has no shape");
	}

	if (failures) {
		fprintf(stderr, "add_network_enterprise: %d failed\n", failures);
		return 1;
	}
	fprintf(stderr, "add_network_enterprise: all checks passed\n");
	return 0;
}
