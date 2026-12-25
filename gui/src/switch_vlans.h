/*
 * switch_vlans.h -- a managed switch's VLAN lines, read per port and written
 * back (project.md 10.1117, 10.1123).
 *
 * A `managed_switch` block and what netcfgd reads of the switch both say the
 * VLANs in swconfig's text: "VID: PORTS", `t` after a tagged port. A person
 * thinks of it the other way round -- which VLAN a port is untagged in, which
 * it carries tagged -- so the window turns the lines into that and back. Only
 * here, so the view and the dialog read one spelling.
 *
 * `t` always means tagged, as the compiler reads it: a port whose own name
 * ends in `t` cannot be written in a list, which the apply says by name.
 *
 * Header-only for `hand_written.h`'s reason: every test lists its sources.
 */
#ifndef NCFG_SWITCH_VLANS_H
#define NCFG_SWITCH_VLANS_H

#include <QList>
#include <QMap>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

#include <algorithm>

/* One port's part in the VLANs the lines name: untagged in one, 0 for none. */
struct ncfg_switch_membership {
	int        untagged = 0;
	QList<int> tagged;
};

/* One line, "10: p3 p8t": its VID (0 where the line is not one) and ports. */
inline int ncfg_switch_vlan_line(const QString &line, QStringList *untagged, QStringList *tagged)
{
	static const QRegularExpression shape(QStringLiteral("^\\s*([0-9]+)\\s*:(.*)$"));
	const QRegularExpressionMatch   found = shape.match(line);

	if (!found.hasMatch()) {
		return 0;
	}
	const int vid = found.captured(1).toInt();
	for (const QString &word : found.captured(2).split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
		if (word.size() > 1 && word.endsWith(QLatin1Char('t'))) {
			if (tagged) {
				*tagged << word.left(word.size() - 1);
			}
		} else if (untagged) {
			*untagged << word;
		}
	}
	return vid >= 1 && vid <= 4094 ? vid : 0;
}

/* Every port's membership in the lines, and the VIDs they name in order. */
inline QMap<QString, ncfg_switch_membership> ncfg_switch_memberships(const QStringList &lines,
                                                                    QList<int> *vids = nullptr)
{
	QMap<QString, ncfg_switch_membership> ports;

	for (const QString &line : lines) {
		QStringList untagged;
		QStringList tagged;
		const int   vid = ncfg_switch_vlan_line(line, &untagged, &tagged);

		if (!vid) {
			continue;
		}
		if (vids && !vids->contains(vid)) {
			vids->append(vid);
		}
		for (const QString &port : untagged) {
			ports[port].untagged = vid;
		}
		for (const QString &port : tagged) {
			if (!ports[port].tagged.contains(vid)) {
				ports[port].tagged.append(vid);
			}
		}
	}
	for (ncfg_switch_membership &one : ports) {
		std::sort(one.tagged.begin(), one.tagged.end());
	}
	return ports;
}

/* "VID: NAME" lines as a map. */
inline QMap<int, QString> ncfg_switch_vlan_names(const QStringList &lines)
{
	static const QRegularExpression shape(QStringLiteral("^\\s*([0-9]+)\\s*:\\s*(.*)$"));
	QMap<int, QString>              names;

	for (const QString &line : lines) {
		const QRegularExpressionMatch found = shape.match(line);

		if (found.hasMatch()) {
			names.insert(found.captured(1).toInt(), found.captured(2).trimmed());
		}
	}
	return names;
}

/* VIDs as a person writes them, "10 20". */
inline QString ncfg_switch_vids_text(const QList<int> &vids)
{
	QStringList words;

	for (int vid : vids) {
		words << QString::number(vid);
	}
	return words.join(QLatin1Char(' '));
}

/* "10, 20" or "10 20" back; false with the word that is not a VID. */
inline bool ncfg_switch_vids_read(const QString &text, QList<int> *vids, QString *bad)
{
	vids->clear();
	for (const QString &word :
	     text.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts)) {
		bool      ok = false;
		const int vid = word.toInt(&ok);

		if (!ok || vid < 1 || vid > 4094) {
			if (bad) {
				*bad = word;
			}
			return false;
		}
		if (!vids->contains(vid)) {
			vids->append(vid);
		}
	}
	std::sort(vids->begin(), vids->end());
	return true;
}

/* The line for VID from the ports' memberships, in ORDER: untagged ports,
 * then tagged ones with `t`. "VID:" where no port is in it. */
inline QString ncfg_switch_line_for(int vid, const QMap<QString, ncfg_switch_membership> &ports,
                                    const QStringList &order)
{
	QStringList words;

	for (const QString &port : order) {
		const ncfg_switch_membership one = ports.value(port);

		if (one.untagged == vid) {
			words << port;
		}
	}
	for (const QString &port : order) {
		if (ports.value(port).tagged.contains(vid) && ports.value(port).untagged != vid) {
			words << port + QLatin1Char('t');
		}
	}
	return words.isEmpty() ? QStringLiteral("%1:").arg(vid)
	                       : QStringLiteral("%1: %2").arg(vid).arg(words.join(QLatin1Char(' ')));
}

#endif /* NCFG_SWITCH_VLANS_H */
