#include "dns_security.h"

#include <qtkit/qtkit_sheet.h>

#include <QComboBox>
#include <QFormLayout>
#include <QLabel>

ncfg_dns_security::ncfg_dns_security(const QString &prefix, QWidget *parent)
{
	transport = new qtkit_combo_box(parent);
	transport->setObjectName(prefix + QStringLiteral("_transport"));
	transport->addItem(QString(), QString());
	transport->addItem(tr("yes"), QStringLiteral("tls"));
	transport->addItem(tr("no"), QStringLiteral("plain"));
	transport->setToolTip(tr("Questions to these servers are encrypted. Write a server as "
	                         "9.9.9.9#dns.quad9.net to have its certificate checked against "
	                         "that name."));
	dnssec = new qtkit_combo_box(parent);
	dnssec->setObjectName(prefix + QStringLiteral("_dnssec"));
	dnssec->addItem(QString(), QString());
	dnssec->addItem(tr("yes"), QStringLiteral("yes"));
	dnssec->addItem(tr("where the servers can"), QStringLiteral("allow"));
	dnssec->addItem(tr("no"), QStringLiteral("no"));
	dnssec->setToolTip(tr("Answers are checked against their signatures. With yes, a name whose "
	                      "signature does not hold is not resolved, nor is any name through a "
	                      "server that passes no signatures on."));
	note = new QLabel(parent);
	note->setObjectName(prefix + QStringLiteral("_security_note"));
	note->setWordWrap(true);
	follow(QString());
}

void ncfg_dns_security::add_to(QFormLayout *form)
{
	form->addRow(tr("DNS over TLS"), transport);
	form->addRow(tr("DNSSEC"), dnssec);
	form->addRow(note);
}

void ncfg_dns_security::load(const QString &transport_word, const QString &dnssec_word)
{
	transport->setCurrentIndex(qMax(0, transport->findData(transport_word)));
	dnssec->setCurrentIndex(qMax(0, dnssec->findData(dnssec_word)));
}

QString ncfg_dns_security::delivering(const QString &own, const QString &host)
{
	return own.isEmpty() || own == QLatin1String("none") ? host : own;
}

/* The document's rule, `check_dns_delivery` in c/src/model/canonical.c. */
void ncfg_dns_security::follow(const QString &mode)
{
	const bool known = !mode.isEmpty();
	const bool resolved = mode == QLatin1String("resolved");
	const bool tls = !known || resolved || mode == QLatin1String("unbound");
	const bool checked = !known || resolved;

	transport->setItemText(0, resolved ? tr("Default (as systemd-resolved is set)")
	                                   : known ? tr("Default (no)") : tr("Default"));
	dnssec->setItemText(0, resolved ? tr("Default (as systemd-resolved is set)")
	                                : known ? tr("Default (as the resolver is set)") : tr("Default"));
	transport->setEnabled(tls || transport->currentIndex() != 0);
	dnssec->setEnabled(checked || dnssec->currentIndex() != 0);
	if (!tls) {
		note->setText(tr("DNS over TLS needs systemd-resolved or unbound as the resolver, and "
		                 "DNSSEC needs systemd-resolved."));
	} else if (!checked) {
		note->setText(tr("DNSSEC can be set here with systemd-resolved as the resolver; unbound "
		                 "follows its own configuration."));
	}
	note->setVisible(!tls || !checked);
}

QStringList ncfg_dns_security::lines() const
{
	QStringList said;

	if (!transport->currentData().toString().isEmpty()) {
		said << QStringLiteral("transport = \"%1\"").arg(transport->currentData().toString());
	}
	if (!dnssec->currentData().toString().isEmpty()) {
		said << QStringLiteral("dnssec = \"%1\"").arg(dnssec->currentData().toString());
	}
	return said;
}
