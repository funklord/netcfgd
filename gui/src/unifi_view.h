/*
 * unifi_view.h -- the UniFi controllers this host sets, and what each says
 * (project.md 10.1114, 10.1123).
 *
 * A `unifi` block names a controller reached over its documented Integration
 * API. The list is the blocks, each with what the daemon last asked of its
 * controller -- whether it was the controller the block pins, its version --
 * and under it the chosen controller's devices, its networks and its WiFi
 * broadcasts, with what netcfgd made among them. Nothing is asked of the
 * controller here: the window holds no key, and the daemon has asked already.
 *
 * Below them, read only, what only the controller's private API says
 * (10.1115): each BSSID's WiFi network on its radio, with the radio's
 * clients and how busy its channel is, and each switch port as it stands.
 * No control writes any of it; an empty cell is one the controller did not
 * give, and a Network the daemon does not read is said in place of rows.
 */
#ifndef NCFG_UNIFI_VIEW_H
#define NCFG_UNIFI_VIEW_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QList>
#include <QSet>
#include <QStringList>
#include <QWidget>

class QPushButton;
class ncfg_table_view;

class ncfg_unifi_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_unifi_view(ncfg_connection *connection, QWidget *parent = nullptr);
	bool reading() const { return read.reading(); }
	bool wait_read(int ms = 10000) const { return read.wait(ms); }
	bool written_by_hand(const QString &name) const { return hand.contains(name); }

public slots:
	void refresh();

private slots:
	void edit_selected();
	void new_controller();
	void show_details();

signals:
	void reported(const QString &summary);
	void changed();

private:
	void open(const ncfg_unifi_row &controller);
	void show_private(const ncfg_unifi_row &controller);
	void show_read(bool ok, const QList<ncfg_unifi_row> &read_controllers,
	               const QStringList &read_secrets, const QSet<QString> &read_hand,
	               const QString &error);

	ncfg_connection      *connection;
	QList<ncfg_unifi_row> controllers;
	QStringList           secret_names;
	QSet<QString>         hand;
	QPushButton          *edit_button;
	ncfg_table_view      *table;
	ncfg_table_view      *devices;
	ncfg_table_view      *networks;
	ncfg_table_view      *broadcasts;
	ncfg_table_view      *air;
	ncfg_table_view      *ports;
	ncfg_pane_read        read;
};

#endif /* NCFG_UNIFI_VIEW_H */
