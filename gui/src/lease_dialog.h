/*
 * lease_dialog.h -- what one device on this network is given and let do.
 *
 * WHAT IT IS FOR (project.md 10.1162)
 *   The leases tab said who holds which address, and to act on a row a person
 *   had to know three other places: the reservations table of the interface's
 *   dialog, a firewall rule by MAC, and the access point's list. This offers
 *   the three by what they do, on the device in front of one, and takes each
 *   back by the same tick.
 *
 * WHAT IT WRITES
 *   Ordinary configuration, each by the code that writes it elsewhere:
 *     - a fixed address and a name: `host "NAME" { mac, address }` in the
 *       interface's `dhcp_server`, saved by the interface dialog itself;
 *     - no way to the internet: the device's MAC in one rule of the firewall,
 *       `drop "blocked-devices"`, first in `forward`. Nothing forwarded passes,
 *       so its own network and this machine are all it reaches. For certain hours
 *       it is a rule of the device's own, `drop "off-hours-MAC"`, beside that one
 *       (project.md 10.1173);
 *     - off the wifi: the access point's `access_control`, saved by the access
 *       point dialog -- put on its deny list, or taken off its allow list.
 *   Only what was changed is written. **Not a "kick"**, which stations_view.h
 *   refuses for being recorded nowhere: each of these is the document's.
 *
 * WHAT A MAC IS WORTH
 *   Phones make up an address for each network, and some a new one now and
 *   then; all three hang on it. Such an address says so in itself, and the
 *   dialog says so where something is bound to it.
 *
 * `root`, because it writes configuration.
 */
#ifndef NCFG_LEASE_DIALOG_H
#define NCFG_LEASE_DIALOG_H

#include "ncfg_connection.h"

#include <QDialog>
#include <QString>

class QCheckBox;
class QLabel;
class QLineEdit;
class QTimeEdit;
class ncfg_word_checks;

/* The rule the devices blocked at every hour are in, and what the name of one
 * device's rule for certain hours begins with. */
extern const char *const ncfg_blocked_rule;
extern const char *const ncfg_hours_rule;

/* When a device is kept off the internet. */
struct ncfg_kept_offline {
	bool        blocked = false;
	QString     hours; /* "21:00-07:00", this machine's time; empty for every hour */
	QStringList days;  /* the days they begin on, "mon"; none for every day */

	bool operator==(const ncfg_kept_offline &other) const
	{
		return blocked == other.blocked && hours == other.hours && days == other.days;
	}
};

/* One device as the leases tab knows it: its lease, or what the configuration
 * says of it where it holds none now. */
struct ncfg_network_device {
	QString   interface;
	QString   address;
	QString   mac; /* empty for a DHCPv6 lease, which has none to act on */
	QString   name;
	bool      leased = false;
	long long expires = 0;

	bool    reserved = false;
	QString reserved_name;
	QString reserved_address;
	/* Why an address cannot be fixed here, empty where one can. */
	QString no_reservation;

	ncfg_kept_offline block;
	QString           no_block;

	/* The access point it is, or was, a station of; empty for a wired one. */
	QString access_point;
	bool    off_wifi = false;
	QString no_wifi;
};

/* Whether an address is one the device made up (the locally administered bit). */
bool ncfg_mac_is_made_up(const QString &mac);

/* A word a reservation may be named by, out of what a device calls itself. */
QString ncfg_reservation_name(const QString &said, const QString &mac);

/* Whether MAC is kept off this access point by an address written in its list. */
bool ncfg_kept_off(const ncfg_access_point_config &access_point, const QString &mac);

/* The access point's list with MAC kept off or let on again. False with why,
 * where a host list or a manufacturer's prefix decides and not an address. */
bool ncfg_keep_off(ncfg_access_point_config *access_point, const QString &mac, bool off,
    QString *error);

/* When the firewall's own rules for blocked devices keep MAC off, if they do. */
ncfg_kept_offline ncfg_block_of(const ncfg_firewall_settings &settings, const QString &mac);

/* "off the internet", with its hours and days where it has them. */
QString ncfg_block_words(const ncfg_kept_offline &block);

/* Every MAC in those rules. */
QStringList ncfg_blocked_devices(const ncfg_firewall_settings &settings);

/* The firewall with MAC blocked so, or not; one that has no `firewall` yet gets one
 * that accepts everything else. False with why, where a rule of those names says
 * more than which device and when. */
bool ncfg_block_device(ncfg_firewall_settings *settings, const QString &mac,
    const ncfg_kept_offline &block, QString *error);

class ncfg_lease_dialog : public QDialog {
	Q_OBJECT

public:
	ncfg_lease_dialog(ncfg_connection *connection, const ncfg_network_device &device,
	    QWidget *parent = nullptr);

	QString outcome() const { return summary; }
	/* Something was written, though a later part may have been refused. */
	bool wrote() const { return !written.isEmpty(); }

private slots:
	void submit();
	void show_effect();

private:
	bool save_address(QString *error);
	bool save_block(QString *error);
	bool save_wifi(QString *error);
	ncfg_kept_offline wanted_block() const;

	ncfg_connection    *connection;
	ncfg_network_device device;
	QStringList         written;
	QString             summary;

	QCheckBox *fixed;
	QLineEdit *name;
	QLineEdit *address;
	QCheckBox *blocked;
	QCheckBox *timed;
	QTimeEdit *from;
	QTimeEdit *until;
	QCheckBox *off_wifi;
	QLabel    *effect;
	QLabel    *note;

	ncfg_word_checks *days;
};

#endif /* NCFG_LEASE_DIALOG_H */
