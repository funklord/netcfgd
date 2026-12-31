/*
 * history_dialog.h -- the configurations that stood before this one, and a
 * backup of the one there is (project.md 10.1165).
 *
 * netcfgd keeps the last twenty that stood (10.1164). This lists them, shows
 * what going back to one would change, and goes back; and it takes the whole
 * configuration out to a file and in again, which is what is left after a disk
 * dies. A restore is undone by itself unless somebody presses *Keep it* in
 * time, so that one which shuts this window out of the machine puts itself
 * right -- but for a machine that has applied nothing yet, which has nothing to
 * go back to, and says so.
 */
#ifndef NCFG_HISTORY_DIALOG_H
#define NCFG_HISTORY_DIALOG_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QByteArray>
#include <QDialog>
#include <QList>

class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTimer;
class ncfg_table_view;

class ncfg_history_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_history_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

	/* The halves behind the two file choosers: given the file, for a test. */
	void save_backup(const QString &path);
	void open_backup(const QString &path);
	bool reading() const { return list_read.reading() || text_read.reading(); }

signals:
	/* The configuration is another one now, or the old one again. */
	void changed();

private slots:
	void ask_save();
	void ask_open();
	void show_selected();
	void restore();
	void keep();
	void put_back();
	void tick();

private:
	void refresh();
	/* What restoring `number`, or `backup` for 0, would change. */
	void show_difference();
	void settled(const QString &text);
	/* " It asks for ..." for the secrets this machine has not, or nothing. */
	QString missing_secrets();

	ncfg_connection            *connection;
	ncfg_table_view            *table;
	QLabel                     *title;
	QPlainTextEdit             *difference;
	QLabel                     *said;
	QPushButton                *save_button;
	QPushButton                *open_button;
	QPushButton                *restore_button;
	QPushButton                *keep_button;
	QPushButton                *back_button;
	QTimer                     *clock;
	QList<ncfg_past_config_row> past;
	/* What Restore would put back: one kept, or a file's bytes. */
	qint64                      number = 0;
	QByteArray                  backup;
	QString                     backup_name;
	QString                     missing;
	bool                        undo = false;
	bool                        may_restore = false;
	/* `said` holds why the last one could not be shown, and goes with it. */
	bool                        said_why_not = false;
	int                         seconds_left = 0;
	ncfg_pane_read              list_read;
	ncfg_pane_read              text_read;
};

#endif /* NCFG_HISTORY_DIALOG_H */
