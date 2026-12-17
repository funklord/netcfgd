/*
 * let_in_dialog.h -- somebody from outside let in to this machine, to view
 * (project.md 10.1077). Their name is asked, netcfgd does the rest as root, and
 * what to give them is shown: a name, a password and a code.
 *
 * The password is said once, by the daemon and here; closed, nobody has it but
 * whoever it was given to.
 */
#ifndef NCFG_LET_IN_DIALOG_H
#define NCFG_LET_IN_DIALOG_H

#include <QDialog>

class QLabel;
class QLineEdit;
class QPushButton;
class QTimer;

class ncfg_connection;

class ncfg_let_in_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_let_in_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

private:
	void begin();
	/* What came of it, asked until it is there. */
	void look();
	void stop(const QString &why);

	ncfg_connection *connection;
	QLineEdit       *name;
	QPushButton     *go;
	QLabel          *given;
	QPushButton     *copy;
	QLabel          *note;
	QTimer          *ask;
	int              looks = 0;
};

#endif /* NCFG_LET_IN_DIALOG_H */
