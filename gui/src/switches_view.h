/*
 * switches_view.h -- the managed switches this host sets over SNMP, and what
 * each holds (project.md 10.1117, 10.1118, 10.1123).
 *
 * A `managed_switch` block names a switch that cannot run netcfgd; this host
 * reads it and sets it. The list is the blocks, each with what the daemon last
 * read of its switch; the table under it, the chosen switch's ports -- link,
 * PVID, the VLANs each carries untagged and tagged, PoE -- and what each hears
 * over LLDP. Nothing is read from the switch here: the window has no secret
 * store to read one with, and the daemon has read it already.
 */
#ifndef NCFG_SWITCHES_VIEW_H
#define NCFG_SWITCHES_VIEW_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QList>
#include <QSet>
#include <QStringList>
#include <QWidget>

class QPushButton;
class ncfg_table_view;

class ncfg_switches_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_switches_view(ncfg_connection *connection, QWidget *parent = nullptr);
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }
	/* Turns the event loop until the read is answered; for a test. */
	bool wait_read(int ms = 10000) const { return read.wait(ms); }
	/* Written by hand outside its own drop-in, so shown and not edited. */
	bool written_by_hand(const QString &name) const { return hand.contains(name); }

public slots:
	void refresh();

private slots:
	void edit_selected();
	void new_switch();
	void show_ports();

signals:
	void reported(const QString &summary);
	/* The configuration changed, so anything showing a plan is stale. */
	void changed();

private:
	void open(const ncfg_managed_switch_row &sw);
	void show_read(bool ok, const QList<ncfg_managed_switch_row> &read_switches,
	               const QStringList &read_secrets, const QSet<QString> &read_hand,
	               const QString &error);

	ncfg_connection               *connection;
	QList<ncfg_managed_switch_row> switches;
	QStringList                    secret_names;
	QSet<QString>                  hand;
	QPushButton                   *edit_button;
	ncfg_table_view               *table;
	ncfg_table_view               *ports;
	ncfg_pane_read                 read;
};

#endif /* NCFG_SWITCHES_VIEW_H */
