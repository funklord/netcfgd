/*
 * join_network.h -- a saved wifi network joined, its password asked for again where it is
 * wrong (project.md 10.1201). For the wifi tab and the tray alike.
 */
#ifndef NCFG_JOIN_NETWORK_H
#define NCFG_JOIN_NETWORK_H

#include <QString>

class QWidget;
class ncfg_connection;

/* Joins `id` on `interface`, asking over `parent`, which the tray has none of, for as long
 * as the password is refused and somebody types one. False with why in `error`. */
bool ncfg_join_network(ncfg_connection *connection, QWidget *parent, const QString &interface,
                       const QString &id, QString *error);

#endif /* NCFG_JOIN_NETWORK_H */
