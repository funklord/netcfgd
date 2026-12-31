#ifndef NCFG_GUI_DNS_SECURITY_H
#define NCFG_GUI_DNS_SECURITY_H

#include <QCoreApplication>
#include <QString>
#include <QStringList>

class QComboBox;
class QFormLayout;
class QLabel;
class QWidget;

/*
 * DNS over TLS and DNSSEC, wherever the window writes a DNS server: the DNS
 * tab, an interface and a saved network (project.md 10.1161).
 *
 * **Three answers each and not two.** Left at its default a scope says nothing,
 * and systemd-resolved then follows its own setting, which may be yes; `no` is
 * a different thing to have written (0339, 10.916).
 *
 * What the resolver in use cannot do is said beside the choices rather than
 * found out from the daemon's refusal, which still stands behind it. A choice
 * already made stays open to change under a resolver that cannot carry it.
 */
class ncfg_dns_security {
	Q_DECLARE_TR_FUNCTIONS(ncfg_dns_security)

public:
	/* `prefix` names the two boxes: `<prefix>_transport`, `<prefix>_dnssec`. */
	ncfg_dns_security(const QString &prefix, QWidget *parent);
	void add_to(QFormLayout *form);

	/* As the document has them, "" for unstated. */
	void load(const QString &transport, const QString &dnssec);
	/* The mode that delivers these servers, as the language names it; ""
	 * where it is not known, which judges nothing. */
	void follow(const QString &mode);
	/* What to write inside a `dns` block, a line each; none for defaults. */
	QStringList lines() const;

	/* A scope's own mode, or the host's where it leaves the matter to it. */
	static QString delivering(const QString &own, const QString &host);

private:
	QComboBox *transport;
	QComboBox *dnssec;
	QLabel    *note;
};

#endif
