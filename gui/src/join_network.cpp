/*
 * join_network.cpp -- see join_network.h.
 */
#include "join_network.h"
#include "in_window.h"
#include "ncfg_connection.h"

#include <QCoreApplication>

bool ncfg_join_network(ncfg_connection *connection, QWidget *parent, const QString &interface,
                       const QString &id, QString *error)
{
	while (!connection->wifi_connect(interface, id, error)) {
		if (!ncfg_connection::password_refused(*error)) {
			return false;
		}
		bool          given = false;
		const QString typed = ncfg_ask_text(
		    parent, QCoreApplication::translate("ncfg_join_network", "join a network"),
		    QCoreApplication::translate("ncfg_join_network",
		                                "The password is not the one \"%1\" has. Type it again:").arg(id),
		    QLineEdit::Password, QString(), &given);
		/* Put away, the network stays with the password it has: one that was
		 * joined before may only have been changed for an evening. */
		if (!given || typed.isEmpty() || !connection->wifi_password(id, typed, error)) {
			return false;
		}
	}
	return true;
}
