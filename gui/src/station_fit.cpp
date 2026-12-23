/*
 * station_fit.cpp -- the rule described in station_fit.h.
 */
#include "station_fit.h"

#include "ncfg_connection.h"

#include <QCoreApplication>

namespace {

QString tr(const char *text)
{
	return QCoreApplication::translate("ncfg_station_fit", text);
}

/* `phase2` is what the method implies, or nothing: PAP inside TTLS, MSCHAPv2
 * inside PEAP, nothing inside EAP-TLS -- with or without `auth=`, any case. */
bool phase2_implied(const QString &method, const QString &phase2)
{
	QString word = phase2.trimmed();
	if (word.isEmpty()) {
		return true;
	}
	if (word.startsWith(QLatin1String("auth="), Qt::CaseInsensitive)) {
		word = word.mid(5);
	}
	return (method == QLatin1String("ttls") && word.compare(QLatin1String("PAP"), Qt::CaseInsensitive) == 0) ||
	       (method == QLatin1String("peap") && word.compare(QLatin1String("MSCHAPV2"), Qt::CaseInsensitive) == 0);
}

bool estate(const QString &reference)
{
	return reference.trimmed().startsWith(QLatin1String("@secret:estate:"));
}

/* Why a certificate or key could not be read by the station, or empty. A
 * `@secret:` reference is read through the resolver, a path must be absolute. */
QString unreadable(const QString &source, const QString &what)
{
	const QString text = source.trimmed();
	if (text.isEmpty()) {
		return tr("names no %1").arg(what);
	}
	if (estate(text)) {
		return tr("keeps its %1 as an estate's secret, which netcfgd's station cannot read")
		    .arg(what);
	}
	if (!text.startsWith(QLatin1String("@secret:")) && !text.startsWith(QLatin1Char('/'))) {
		return tr("names its %1 by no absolute path").arg(what);
	}
	return QString();
}

} /* namespace */

ncfg_eap_shape ncfg_eap_shape_of(const ncfg_saved_network_row &network)
{
	ncfg_eap_shape shape;
	if (network.security != QLatin1String("eap")) {
		return shape;
	}
	shape.method = network.eap_method;
	shape.phase2 = network.phase2;
	shape.ca_cert = network.ca_cert;
	shape.client_cert = network.client_cert;
	shape.private_key = network.private_key;
	shape.password = network.credential_reference;
	return shape;
}

QString ncfg_station_leaves_out(const ncfg_eap_shape &eap, bool *no_ca)
{
	if (no_ca) {
		*no_ca = false;
	}
	const QString method = eap.method.trimmed().toLower();

	if (method == QLatin1String("pwd")) {
		return tr("is joined by EAP-PWD, which netcfgd's station does not do");
	}
	if (method != QLatin1String("peap") && method != QLatin1String("ttls") &&
	    method != QLatin1String("tls")) {
		return tr("is joined by an EAP method netcfgd's station does not know");
	}
	if (!phase2_implied(method, eap.phase2)) {
		const QString inner = method == QLatin1String("ttls")   ? QStringLiteral("PAP")
		                      : method == QLatin1String("peap") ? QStringLiteral("MSCHAPv2")
		                                                        : tr("no inner method");
		return tr("asks for %1 inside the tunnel, where netcfgd's station does only %2")
		    .arg(eap.phase2.trimmed(), inner);
	}
	if (eap.ca_cert.trimmed().isEmpty()) {
		if (no_ca) {
			*no_ca = true;
		}
		return tr("names no CA certificate to check the server against");
	}
	QString why = unreadable(eap.ca_cert, tr("CA certificate"));
	if (!why.isEmpty()) {
		return why;
	}
	if (method == QLatin1String("tls")) {
		why = unreadable(eap.client_cert, tr("client certificate"));
		return why.isEmpty() ? unreadable(eap.private_key, tr("private key")) : why;
	}
	if (estate(eap.password)) {
		return tr("keeps its password as an estate's secret, which netcfgd's station "
		          "cannot read");
	}
	return QString();
}

QString ncfg_station_note(const QStringList &radios, const QString &reason, bool no_ca)
{
	if (radios.isEmpty() || reason.isEmpty()) {
		return QString();
	}
	QString text = tr("Not joined on %1, which netcfgd's own station drives: this network %2.")
	                   .arg(radios.join(QStringLiteral(", ")), reason);
	/* The one reason whose cost is not obvious: wpa_supplicant would join, and
	 * the password would go to whoever answered. */
	if (no_ca) {
		text += QLatin1Char(' ') +
		        tr("Without one nothing shows the server is the network's own, and the "
		           "password would go to whoever answers to its name: wpa_supplicant joins "
		           "such a network unchecked, and the station will not. Name the CA that "
		           "signed the server's certificate.");
	} else {
		text += QLatin1Char(' ') +
		        tr("A radio with `backend = \"wpa_supplicant\"` joins it.");
	}
	return text;
}
