/*
 * log_dialog.h -- the daemon's latest log lines (project.md 10.1167).
 *
 * The events tab says what moved since the window opened. This says what netcfgd
 * did and why, before that too, on whichever machine the window shows: a phone
 * or another host's window has no journal to open. What it holds is the newest
 * lines the daemon keeps in memory; the journal is the whole.
 */
#ifndef NCFG_LOG_DIALOG_H
#define NCFG_LOG_DIALOG_H

#include <qtkit/qtkit_wrapping_check.h>

#include <QDialog>

class ncfg_connection;
class ncfg_table_view;

class ncfg_log_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_log_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

private:
	void load();

	ncfg_connection      *connection;
	ncfg_table_view      *table;
	qtkit_wrapping_check *trouble;
};

#endif /* NCFG_LOG_DIALOG_H */
