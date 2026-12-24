/*
 * logins_view.h -- who may log in to this estate's networks.
 *
 * The people behind an access point's `login` block (project.md 10.954): each
 * a name, a password and the VLAN their station is put in. fuzznet keeps and
 * decides them, so this asks the daemon's own fuzznet node rather than the
 * configuration -- which is why a save here is in force at once, on every host
 * of the estate, with no reload and nothing to apply, and the view says so.
 *
 * **Not fuzznet's `logins_view`**, which its GUIs share: that one takes any
 * audience and the attributes as text, and only netcfgd knows that `vlan=` is
 * a number from 1 to 4094. It also brings fuzznet's whole typed client.
 *
 * A password is never shown, nor whether there is one: fuzznet keeps only a
 * verifier, and answers neither.
 */
#ifndef NCFG_LOGINS_VIEW_H
#define NCFG_LOGINS_VIEW_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QDialog>
#include <QWidget>

class ncfg_table_view;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;

class ncfg_login_dialog : public QDialog {
	Q_OBJECT

public:
	/* `login` empty for a new one; otherwise whose VLAN and password change.
	 * `taken` are the principals already kept, which a new one may not be. */
	ncfg_login_dialog(ncfg_connection *connection, const ncfg_login_row &login,
	    const QStringList &taken, QWidget *parent = nullptr);

	/* What was done, for the status line; empty until something was. */
	QString outcome() const;

public slots:
	void submit();

private:
	ncfg_connection *connection;
	ncfg_login_row   before;
	QStringList      taken;
	QLineEdit       *name;
	QSpinBox        *vlan;
	QLineEdit       *password;
	QLabel          *note;
	QString          done;
};

/*
 * One person's devices that log in by certificate (10.956): which, one more
 * from a file, one fewer. Each is in force as it is pressed, so this has a
 * close and no save.
 */
class ncfg_login_devices_dialog : public QDialog {
	Q_OBJECT

public:
	ncfg_login_devices_dialog(ncfg_connection *connection, const ncfg_login_row &login,
	    QWidget *parent = nullptr);

	/* What was done last, for the status line; empty until something was. */
	QString outcome() const;

public slots:
	void refresh();
	void add_device();

private slots:
	void choose_file();
	void remove_selected();

private:
	ncfg_connection              *connection;
	ncfg_login_row                login;
	ncfg_table_view              *table;
	QLineEdit                    *file;
	QLineEdit                    *label;
	QPushButton                  *remove_button;
	QList<ncfg_login_device_row>  shown;
	QString                       done;
};

class ncfg_logins_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_logins_view(ncfg_connection *connection, QWidget *parent = nullptr);
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }

public slots:
	void refresh();

signals:
	void reported(const QString &summary);

private slots:
	void add();
	void change_selected();
	void devices_selected();
	void remove_selected();

private:
	void edit(const ncfg_login_row &login);
	/* Refresh, and say `said` once its answer is drawn. */
	void refresh_saying(const QString &said);
	void show_logins(bool answered, const QString &error,
	                 const QList<ncfg_login_device_row> &devices, bool askable);

	ncfg_connection       *connection;
	ncfg_table_view       *table;
	QPushButton           *add_button;
	QPushButton           *change_button;
	QPushButton           *devices_button;
	QPushButton           *remove_button;
	QList<ncfg_login_row>  shown;
	/* A sentence of the person's own act, said again once the read it set
	 * off has drawn its count. */
	QString                said_after_read;
	ncfg_pane_read         read;
};

#endif /* NCFG_LOGINS_VIEW_H */
