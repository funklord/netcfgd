/*
 * traffic_dialog.h -- which device uses the internet now (project.md 10.1177).
 *
 * What a router is asked when the connection is slow: whose it is. Refreshed while it
 * is open and not otherwise, since the kernel is looked at only when somebody asks.
 */
#ifndef NCFG_TRAFFIC_DIALOG_H
#define NCFG_TRAFFIC_DIALOG_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QDialog>

class QTimer;
class ncfg_table_view;

/* A look as the table has it: the device, its address, down, up, connections. */
QList<QStringList> ncfg_traffic_cells(const ncfg_traffic_look &look);

class ncfg_traffic_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_traffic_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

private:
	void look_again();

	ncfg_table_view *table;
	QTimer          *often;
	ncfg_pane_read   read;
};

#endif /* NCFG_TRAFFIC_DIALOG_H */
