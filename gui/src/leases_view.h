/*
 * leases_view.h -- who holds which address from netcfgd's DHCP servers
 * (decision 0303), and what each of them is given and let do.
 *
 * UniFi's client list, and the greppable record 0297 put under /run read back:
 * each server's unexpired leases, the address, the MAC and the name the client
 * sent. **From the observation, not the document**, so it sits beside
 * `stations` on the machine side.
 *
 * **And a device can be acted on where it is seen** (10.1162): a fixed address
 * and a name, off the internet, off the wifi, by lease_dialog.h, which writes
 * the document. What the document keeps about a device is shown in the last
 * column, and a device it keeps something about is listed though it holds no
 * lease now, or there would be nowhere here to take it back once the lease
 * ran out.
 */
#ifndef NCFG_LEASES_VIEW_H
#define NCFG_LEASES_VIEW_H

#include "lease_dialog.h"
#include "pane_read.h"

#include <QList>
#include <QWidget>

class QPushButton;
class ncfg_connection;
class ncfg_table_view;

class ncfg_leases_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_leases_view(ncfg_connection *connection, QWidget *parent = nullptr);
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }
	/* The listed device of this MAC, or an empty one. */
	ncfg_network_device device(const QString &mac) const;

public slots:
	void refresh();

signals:
	void reported(const QString &summary);
	void changed();

private slots:
	void change_selected();
	void show_traffic();
	void wake_selected();

private:
	void show_devices(bool ok, const QList<ncfg_network_device> &found, const QString &error);

	ncfg_connection           *connection;
	ncfg_table_view           *table;
	QPushButton               *change_button;
	QPushButton               *wake_button;
	QList<ncfg_network_device> devices;
	ncfg_pane_read             read;
};

#endif /* NCFG_LEASES_VIEW_H */
