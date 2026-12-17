/*
 * firewall_import_dialog.h -- the firewall this machine has in iptables, taken
 * over by netcfgd (project.md 10.1057).
 *
 * netcfgd converts; this shows what it would be, what would not come along and
 * what to know, and asks. Switching is undone by itself unless somebody presses
 * *Keep it* in time, so that a firewall which shuts this window out of the
 * machine puts itself right.
 */
#ifndef NCFG_FIREWALL_IMPORT_DIALOG_H
#define NCFG_FIREWALL_IMPORT_DIALOG_H

#include <QDialog>

class QCheckBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTimer;
class ncfg_connection;

class ncfg_firewall_import_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_firewall_import_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

	/* Read and shown; false, and said, where there is nothing to take over. */
	bool load();

signals:
	/* The machine's firewall is another one now, or the old one again. */
	void changed();

private slots:
	void switch_over();
	void keep();
	void put_back();
	void tick();

private:
	void settled(const QString &said);

	ncfg_connection *connection;
	QString          text;
	QString          name;
	QPlainTextEdit  *shown;
	QLabel          *left_title;
	QPlainTextEdit  *left;
	QLabel          *notes;
	QCheckBox       *anyway;
	QLabel          *said;
	QPushButton     *switch_button;
	QPushButton     *keep_button;
	QPushButton     *back_button;
	QPushButton     *close_button;
	QTimer          *clock;
	int              seconds_left = 0;
};

#endif /* NCFG_FIREWALL_IMPORT_DIALOG_H */
