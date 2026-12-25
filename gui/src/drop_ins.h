/*
 * drop_ins.h -- which blocks of a kind are written by hand, from one listing
 * of the configuration's files (10.778, 10.1123).
 *
 * `ncfg_connection::written_by_hand` asks the daemon once a block; a view that
 * lists many blocks asks once for all of them, off the window's thread, with
 * the same rule: a block not in `conf.d/PREFIX-NAME.conf` was written by hand,
 * and design section 9.4 leaves it read-only to clients.
 *
 * Header-only for `hand_written.h`'s reason: every test lists its sources.
 */
#ifndef NCFG_DROP_INS_H
#define NCFG_DROP_INS_H

#include "ncfg_connection.h"

#include <QSet>
#include <QString>
#include <QStringList>

/* Of NAMES, those with no drop-in of their own named PREFIX-NAME; empty where
 * the files cannot be listed, so nothing is wrongly made read-only. */
inline QSet<QString> ncfg_hand_written(ncfg_connection &reader, const QString &prefix,
                                       const QStringList &names)
{
	QList<ncfg_config_row> files;
	QSet<QString>          hand;

	if (names.isEmpty() || !reader.configs(&files, nullptr)) {
		return hand;
	}
	for (const QString &name : names) {
		const QString drop_in = QStringLiteral("%1-%2").arg(prefix, name);
		const QString file = QStringLiteral("conf.d/%1.conf").arg(drop_in);
		bool          own = false;
		for (const ncfg_config_row &row : files) {
			own = own || row.name == drop_in || row.file == file;
		}
		if (!own) {
			hand.insert(name);
		}
	}
	return hand;
}

#endif /* NCFG_DROP_INS_H */
