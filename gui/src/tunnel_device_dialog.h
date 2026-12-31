/*
 * tunnel_device_dialog.h -- a phone, or any other device, let onto a WireGuard
 * tunnel this machine serves (project.md 10.1158).
 *
 * Asked once: what it is called, and where this machine is reached from outside,
 * which is filled in where an address here says so and never looked up. Then the
 * peer is written, and after that the device's own file is shown, as a code its
 * WireGuard app scans and as text. That is the only time: the key in it is kept
 * by nobody here, so a closed dialog cannot be asked for it again.
 */
#ifndef NCFG_TUNNEL_DEVICE_DIALOG_H
#define NCFG_TUNNEL_DEVICE_DIALOG_H

#include <QDialog>
#include <QString>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QWidget;
class fzn_qr_view;
class ncfg_connection;

class ncfg_tunnel_device_dialog : public QDialog {
	Q_OBJECT

public:
	ncfg_tunnel_device_dialog(ncfg_connection *connection, const QString &tunnel,
	                          QWidget *parent = nullptr);
	~ncfg_tunnel_device_dialog() override;

	/* A peer was written, whatever was done with its file. */
	bool added() const { return written; }

private:
	void add();

	ncfg_connection *connection;
	QString          tunnel;
	bool             written = false;
	QWidget         *asking;
	QLineEdit       *name;
	QLineEdit       *endpoint;
	QLineEdit       *dns;
	QCheckBox       *everything;
	fzn_qr_view     *view;
	QPlainTextEdit  *file;
	QLabel          *note;
	QPushButton     *add_button;
};

#endif /* NCFG_TUNNEL_DEVICE_DIALOG_H */
