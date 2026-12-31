/*
 * button_dialog.h -- a device without a keyboard joins by its button (10.1183).
 *
 * A printer or a smart plug has a button where a phone has a camera: this presses the access
 * point's (`wifi_button`) as it opens, says to press the device's, and says what came of it.
 * Closing it takes nothing back; the access point stops waiting by itself.
 */
#ifndef NCFG_BUTTON_DIALOG_H
#define NCFG_BUTTON_DIALOG_H

#include <QDialog>

class QLabel;
class QPushButton;
class QTimer;
class ncfg_connection;

class ncfg_button_dialog : public QDialog {
	Q_OBJECT

public:
	ncfg_button_dialog(ncfg_connection *connection, const QString &interface, const QString &name,
	    QWidget *parent = nullptr);

private slots:
	void press();
	void look();

private:
	void ask(bool pressed);

	ncfg_connection *connection;
	const QString    interface;
	const QString    name;
	QLabel          *said;
	QPushButton     *again_button;
	QTimer          *clock;
	int              seconds_left = 0;
};

#endif /* NCFG_BUTTON_DIALOG_H */
